"""The two-principal differential: the caller side, outside Phase 31.

A principal differential is the question that finds cross-user access-control
defects: does the SAME target decide differently for two DIFFERENT principals?
The capability contract already says exactly that -- ``DIFFERENTIAL_PAIR``,
``evidence_contract`` naming "distinct principal identity ... for each request",
``fail_closed_conditions`` including "an anonymous observation establishes no
principal scope" and "identical responses under distinct principals establish no
object identifier".

Until now the campaign could not run one, for a reason that was never stated in
one place:

* ``agent/live_authorization.py`` is FROZEN and binds exactly ONE credential
  reference, and the sanctioned credential lease is one-take for ONE request.
  Only strictly read-only single-request operation classes may carry a
  credential, so a two-request ``DIFFERENTIAL_PAIR`` cannot carry one itself.
* The capabilities therefore declared ``credential_policy = NONE`` -- no
  reference at all -- while their contracts demanded distinct principals.  The
  result was 2,030 candidate edges whose validating capability "has no
  live-executable input form in this campaign's single-principal read-only
  transport": honest, and permanently unresolvable.
* The declared input form for these capabilities did not exist, so the planner
  planned them as offline hypothesis coverage: they observed nothing, and the
  operator was never asked for the second principal.

The seam is therefore TWO SEPARATE authorized single-request operations -- one
per principal -- composed by the caller side and compared at zero cost.  Each
request goes through the frozen ``LiveValidationRunner`` with its own prepared
root and its own ``LiveAuthorization`` (``prepare_campaign`` mints a fresh root
per call, and the credential reference is bound per authorization), so nothing
inside Phase 31 changes and nothing here manufactures authority.

What the caller owns:
* knowing which capability needs distinct principals;
* reading the operator's second principal REFERENCE (an opaque name, never a
  value) from the campaign's answered input request;
* executing both requests through the existing single-request path;
* comparing the two retained responses and recording what was established.

The comparison NEVER claims a vulnerability.  It records one of:
* ``observation`` -- both requests retained evidence AND the responses
  distinguished the semantic the contract names;
* ``inconclusive`` -- they did not (identical, or one was refused), which
  answers the question in the negative for THIS target, not a vulnerability;
* nothing at all -- when either request failed to run, because an operation that
  did not execute is not evidence.
"""

from __future__ import annotations

from typing import Any, Mapping, MutableMapping, Sequence, Tuple

#: The declared input form's field naming principal B's credential reference.
#: An empty placeholder, so the planner puts it in ``inputs_needed`` and the
#: scheduler asks the operator rather than inventing an identity.
SECOND_PRINCIPAL_INPUT = "second_principal_reference"

#: The two operation classes a principal differential is expressed through.
#: A pair is never its own credentialed operation: each side is one read-only
#: authenticated observation, and the differential is the comparison.
_DIFFERENTIAL_CLASSES = frozenset({"DIFFERENTIAL_PAIR"})

#: What the comparison may conclude.  ``observation`` is the only one that says
#: anything was seen; the others say the question went unanswered.
VERDICT_DISTINGUISHED = "observation"
VERDICT_INDISTINGUISHED = "inconclusive"
VERDICT_DENIED = "inconclusive"
VERDICT_NOT_RUN = "not_run"


def needs_distinct_principals(capability_id: str) -> bool:
    """Does this capability's contract require principals that differ?

    Read from the registered contract's ``operation_class`` -- the project's
    own record of the operation's shape -- rather than restated here, so a new
    capability inherits the right behaviour by declaring its class.
    """
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX

    contract = CAPABILITY_INDEX.get(str(capability_id or ""))
    if contract is None:
        return False
    operation_class = getattr(contract, "operation_class", None)
    return getattr(operation_class, "name", "") in _DIFFERENTIAL_CLASSES


def second_principal_reference_of(plan: Mapping[str, Any]) -> str:
    """The operator's second-principal reference, if one is on record.

    A REFERENCE, never a value.  Two places it may legitimately live:

    * the campaign's ``operator_credential_reference`` block, when the plan was
      written with a second principal alongside the first;
    * an answered input request of kind ``second_principal_reference`` -- the
      operator filling the GUI field while the campaign runs.

    An absent or malformed entry is absent: the campaign asks again rather than
    assuming an authority it does not have.
    """
    recorded = plan.get("operator_credential_reference")
    if isinstance(recorded, Mapping):
        second = str(recorded.get("second_credential_reference", "") or "")
        if second.strip():
            return second.strip()
    return ""


def second_principal_reference_from_requests(
        input_requests: Sequence[Mapping[str, Any]]) -> str:
    """The answered second-principal reference from the input-request queue.

    The operator's answer to the question the scheduler raised.  A PENDING
    request is not an answer: an unanswered question is a blocker, never a
    credential.
    """
    for request in input_requests or ():
        if str(request.get("question_kind", "")) != SECOND_PRINCIPAL_INPUT:
            continue
        if str(request.get("status", "")) != "answered":
            continue
        supplied = str(request.get("supplied_reference", "") or "").strip()
        if supplied:
            return supplied
    return ""


def compare_principal_outcomes(first: Mapping[str, Any],
                               second: Mapping[str, Any]
                               ) -> Tuple[str, str, Mapping[str, Any]]:
    """Compare two authorized outcomes for one target, honestly.

    (verdict, statement, evidence) -- the caller records it as one observation.

    Neither response is inspected here beyond what the two execution outcomes
    report: status, bounded body length and digest, and whether either was
    refused.  This is a comparison of the AUTHORIZED OUTCOMES the contract
    names, not an interpretation of application behaviour -- the semantic the
    capability establishes is recorded in the campaign's own hypothesis, and
    the differential answers whether the target distinguishes it.

    A denial on either side is reported as a denial.  The capability contract
    says so explicitly ("a 403 or 401 on either principal establishes denial,
    not object scoping"), and reporting it as a distinguishing outcome would
    turn a refusal into a finding.
    """
    first_ran = bool(first.get("executed"))
    second_ran = bool(second.get("executed"))
    if not first_ran or not second_ran:
        return (VERDICT_NOT_RUN,
                "only %d of the 2 principal requests executed; an operation "
                "that did not run is not evidence"
                % (int(first_ran) + int(second_ran)), {})

    def _denied(outcome: Mapping[str, Any]) -> str:
        return str(outcome.get("response_status", "") or "").strip()

    first_status = _denied(first)
    second_status = _denied(second)
    if first_status in ("401", "403") or second_status in ("401", "403"):
        return (VERDICT_DENIED,
                "one principal was refused (%s / %s); a refusal establishes "
                "denial, not principal scoping"
                % (first_status, second_status),
                {"first_status": first_status,
                 "second_status": second_status})

    # Distinguished means the two authorized outcomes DIFFERED.  The names say
    # what they mean: an earlier version of this test's failure came from a
    # condition written as ``same_digest`` for a digests-differ comparison and
    # ``same_length`` for a lengths-equal one, which returned
    # "distinguished" for two identical responses and "indistinguishable" for
    # two of clearly different lengths.
    digests_differ = (str(first.get("body_digest", "")) !=
                      str(second.get("body_digest", "")))
    lengths_differ = (int(first.get("body_length", 0) or 0) !=
                      int(second.get("body_length", 0) or 0))
    if digests_differ or lengths_differ:
        return (VERDICT_DISTINGUISHED,
                "the two principals received different authorized outcomes on "
                "the same target (status %s / %s, body length %s / %s); the "
                "target distinguishes the semantic the capability establishes"
                % (first_status, second_status,
                   first.get("body_length", 0),
                   second.get("body_length", 0)),
                {"first_status": first_status,
                 "second_status": second_status,
                 "first_body_length": int(first.get("body_length", 0) or 0),
                 "second_body_length": int(second.get("body_length", 0) or 0),
                 "first_body_digest": str(first.get("body_digest", "")),
                 "second_body_digest": str(second.get("body_digest", ""))})

    return (VERDICT_INDISTINGUISHED,
            "the two principals received indistinguishable outcomes on the "
            "same target (status %s / %s, body length %s); the question is "
            "unanswered, not answered in the negative"
            % (first_status, second_status, first.get("body_length", 0)),
            {"first_status": first_status,
             "second_status": second_status,
             "first_body_length": int(first.get("body_length", 0) or 0),
             "second_body_length": int(second.get("body_length", 0) or 0)})


def principal_reference_for(action: Mapping[str, Any],
                            campaign_reference: str,
                            second_reference: str = "") -> Tuple[str, str]:
    """(principal_a_reference, this_action's_reference) for one action.

    Principal A is the campaign's own on-record reference.  Principal B's is
    the operator's answer, supplied by the CALLER -- the scheduler reads it
    from the answered input request, because that is where the operator put
    it and where a process boundary can still see it.  Neither is invented:
    an absent B means the differential cannot run, and the action must be
    class_2 waiting for that input.
    """
    resolved = action.get("resolved_inputs") or {}
    is_second = str(resolved.get("principal", "")) == "second"
    this = str(second_reference or "").strip() if is_second else \
        str(campaign_reference or "").strip()
    return (str(campaign_reference or "").strip(), this)
