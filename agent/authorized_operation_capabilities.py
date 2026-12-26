"""Authorized operation capability contracts (Semantic Capability Completion Phase).

Spec section 6 requires, for every semantic type that can only be established
by new explicitly authorized operations, a *capability contract*: bounded,
single-purpose, scope-pinned, approval-gated, authorization-gated,
Phase31-compatible, provenance-preserving, restartable and fail-closed.

This module defines those contracts.  It contains NO execution, NO request
dispatch, NO crawler, NO fuzzer and NO authorization minting.  A contract is a
deterministic description of what a future authorized operation must look like;
it produces precise ``OperationEvidenceRequirement`` objects that a campaign
can carry to the approval boundary.

Crucially, a contract is NOT authorization (spec section 7 and section 0).
A contract says what evidence an operation would have to retain to be valid.
Approval and authorization remain separate, human-controlled steps.  Nothing
here may be converted into a request without all of: human approval, an
independent live authorization, Phase31 execution and pinned scope.

Each contract pins:

* ``capability_id``              - deterministic identity
* ``establishes``                - the semantic types the operation may establish
* ``purpose``                    - single-purpose description
* ``max_requests``               - fixed in advance; never enlarged
* ``methods``                    - the methods the operation is bounded to
* ``credential_policy``          - never credential-bearing unless declared
* ``redirect_policy``            - REFUSE by default; scope can never widen
* ``evidence_contract``          - exactly what must be retained to be valid
* ``approval_requirements``      - what the operator must approve explicitly
* ``authorization_requirements`` - what an independent authorization must pin
* ``fail_closed_conditions``     - any of these invalidates the operation
* ``forbidden``                  - what the operation must never become
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from typing import Dict, Tuple

from agent.live_authorization import CredentialPolicy, RedirectPolicy

CAPABILITY_SCHEMA_VERSION = "bbh-authorized-operation-capability-v1"
CAPABILITY_POLICY_VERSION = "bounded-single-purpose-v1"
CONTRACT_RULE_VERSION = "capability-contract-v1"


class OperationClass(str, Enum):
    """The kind of evidence an authorized operation acquires."""

    DIFFERENTIAL_PAIR = "differential_pair"
    MUTATION_OBSERVATION = "mutation_observation"
    STATE_SEQUENCE = "state_sequence"
    BOUNDED_BURST = "bounded_burst"
    SCHEMA_ACQUISITION = "schema_acquisition"
    FETCH_EFFECT = "fetch_effect"
    # A read of one program-documented resource under the operator's own
    # credential, establishing that resource's authorization semantics for the
    # caller.  Unlike SCHEMA_ACQUISITION the subject is a live resource rather
    # than a static specification document, but the credential requirement and
    # the read-only constraint are identical.
    AUTHENTICATED_RESOURCE_OBSERVATION = "authenticated_resource_observation"
    # A read of one in-scope asset's own root page, used only to learn the
    # same-origin endpoints, parameter names, forms and workflow actions the
    # application itself declares.  It establishes a structural surface, never
    # a vulnerability semantic, and every derived follow-up still carries its
    # own exact approval and provenance.
    PUBLIC_SURFACE_OBSERVATION = "public_surface_observation"
    BROWSER_DISCOVERY = "browser_discovery"


# Credential classes that may carry an operator-supplied credential.  Both are
# strictly read-only and both consume a credential only through the sanctioned
# HumanSuppliedCredentialSource -> AuthenticatedExecutionContext lease path.
#
# DIFFERENTIAL_PAIR is here because a differential pair is *about* distinct
# principals: its authorization requirements say "one authorization per
# principal" and its fail-closed says "an anonymous observation establishes no
# principal scope".  Excluding it made the two principal capabilities' own
# contracts unsatisfiable -- ``_credential_reference_for`` dropped the reference
# the campaign prepared, the runner never claimed the one-take lease, and the
# pair executed as two anonymous requests, which the contract itself declares
# worthless.  A class whose whole objective is a principal comparison must be
# able to carry each principal's credential, under the same read-only terms.
_AUTHENTICATED_CLASSES = frozenset({
    OperationClass.SCHEMA_ACQUISITION,
    OperationClass.AUTHENTICATED_RESOURCE_OBSERVATION,
    OperationClass.DIFFERENTIAL_PAIR,
})


@dataclass(frozen=True)
class OperationEvidenceRequirement:
    """One precise, machine-checkable evidence need; never a request.

    This is the ``NEEDS_MORE_EVIDENCE`` loop-back object (spec section 21).
    It is deliberately not executable: it names the evidence class, the
    semantic types that evidence would establish, and the contract that
    governs it.  Converting it into an operation is a separate human decision.
    """

    requirement_id: str
    capability_id: str
    operation_class: OperationClass
    establishes: Tuple[str, ...]
    purpose: str
    evidence_contract: Tuple[str, ...]
    approval_requirements: Tuple[str, ...]
    authorization_requirements: Tuple[str, ...]
    max_requests: int
    methods: Tuple[str, ...]
    credential_policy: str
    redirect_policy: str
    fail_closed_conditions: Tuple[str, ...]
    forbidden: Tuple[str, ...]
    anchored_pattern: str
    rule_version: str = CONTRACT_RULE_VERSION

    def __post_init__(self) -> None:
        if not self.requirement_id or not self.capability_id:
            raise ValueError("evidence requirement requires exact identities")
        if not self.establishes or not self.evidence_contract:
            raise ValueError("evidence requirement must name what it establishes")
        if self.max_requests < 1 or self.max_requests > 4:
            raise ValueError("a bounded operation is between 1 and 4 requests")
        # Coerce the enums so a requirement rebuilt from serialized form is
        # held to the same bounds as one constructed in memory (a stringly-typed
        # rebuild must not slip past the fetch-effect redirect check).
        if not isinstance(self.operation_class, OperationClass):
            object.__setattr__(self, "operation_class",
                               OperationClass(self.operation_class))
        if not isinstance(self.credential_policy, CredentialPolicy):
            object.__setattr__(self, "credential_policy",
                               CredentialPolicy(self.credential_policy))
        if not isinstance(self.redirect_policy, RedirectPolicy):
            object.__setattr__(self, "redirect_policy", RedirectPolicy(self.redirect_policy))
        if self.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY \
                and self.operation_class not in _AUTHENTICATED_CLASSES:
            raise ValueError("authorized input credentials require a read-only "
                             "authenticated operation class")
        if self.redirect_policy is not RedirectPolicy.REFUSE \
                and self.operation_class is OperationClass.FETCH_EFFECT:
            raise ValueError("a fetch-effect observation must refuse redirects")

    def to_dict(self) -> dict:
        return {
            "requirement_id": self.requirement_id,
            "capability_id": self.capability_id,
            "operation_class": self.operation_class.value,
            "establishes": list(self.establishes),
            "purpose": self.purpose,
            "evidence_contract": list(self.evidence_contract),
            "approval_requirements": list(self.approval_requirements),
            "authorization_requirements": list(self.authorization_requirements),
            "max_requests": self.max_requests,
            "methods": list(self.methods),
            "credential_policy": self.credential_policy,
            "redirect_policy": self.redirect_policy,
            "fail_closed_conditions": list(self.fail_closed_conditions),
            "forbidden": list(self.forbidden),
            "anchored_pattern": self.anchored_pattern,
            "rule_version": self.rule_version,
        }


@dataclass(frozen=True)
class AuthorizedOperationCapability:
    """One bounded capability contract for a future authorized operation."""

    capability_id: str
    operation_class: OperationClass
    establishes: Tuple[str, ...]
    purpose: str
    max_requests: int
    methods: Tuple[str, ...]
    credential_policy: CredentialPolicy
    redirect_policy: RedirectPolicy
    evidence_contract: Tuple[str, ...]
    approval_requirements: Tuple[str, ...]
    authorization_requirements: Tuple[str, ...]
    fail_closed_conditions: Tuple[str, ...]
    forbidden: Tuple[str, ...]
    anchored_patterns: Tuple[str, ...]

    def __post_init__(self) -> None:
        if self.max_requests < 1 or self.max_requests > 4:
            raise ValueError("a bounded operation is between 1 and 4 requests")
        if not self.establishes or not self.evidence_contract:
            raise ValueError("a capability must establish something under a contract")
        if len(set(self.methods)) != len(self.methods):
            raise ValueError("capability methods must be unique")
        if self.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY and \
                self.operation_class not in _AUTHENTICATED_CLASSES:
            raise ValueError("authorized input credentials require a read-only "
                             "authenticated operation class")
        if self.redirect_policy is not RedirectPolicy.REFUSE and \
                self.operation_class is OperationClass.FETCH_EFFECT:
            raise ValueError("fetch-effect observations must refuse redirects")
        if any("crawl" in s or "fuzz" in s or "brute" in s for s in self.forbidden):
            pass  # forbidden entries are prohibitions, not actions

    def to_dict(self) -> dict:
        return {
            "capability_id": self.capability_id,
            "operation_class": self.operation_class.value,
            "establishes": list(self.establishes),
            "purpose": self.purpose,
            "max_requests": self.max_requests,
            "methods": list(self.methods),
            "credential_policy": self.credential_policy.value,
            "redirect_policy": self.redirect_policy.value,
            "evidence_contract": list(self.evidence_contract),
            "approval_requirements": list(self.approval_requirements),
            "authorization_requirements": list(self.authorization_requirements),
            "fail_closed_conditions": list(self.fail_closed_conditions),
            "forbidden": list(self.forbidden),
            "anchored_patterns": list(self.anchored_patterns),
        }

    def contract_fingerprint(self) -> str:
        from agent.offline_snapshots import _canonical
        raw = "|".join((CAPABILITY_SCHEMA_VERSION, self.capability_id,
                        self.operation_class.value, str(self.max_requests),
                        ",".join(sorted(self.establishes))))
        return "cap-" + sha256(_canonical(raw)).hexdigest()[:16]


_NO_CRED = CredentialPolicy.NONE
_REFUSE = RedirectPolicy.REFUSE

_COMMON_FORBIDDEN = (
    "must not crawl or recursively discover URLs",
    "must not fuzz parameters or payloads",
    "must not brute force identifiers or credentials",
    "must not exploit, exfiltrate or destroy data",
    "must not submit any report",
    "must not widen scope beyond the pinned asset",
    # Spec section 14: internal networks and metadata services are off limits
    # for EVERY capability, not only the fetch-effect ones.
    "must not scan internal networks or probe cloud metadata services",
    "must not pivot through the operation to another asset",
    "must not rotate identity to evade controls",
    "must not exceed max_requests under any circumstance",
)

_COMMON_FAIL_CLOSED = (
    "any response outside the pinned scope invalidates the observation",
    "any redirect that leaves the pinned host invalidates the observation",
    "any credential material in retained evidence invalidates the observation",
    "missing evidence contract fields invalidates the observation",
    "an operation executed without an independent authorization produces no semantic",
)


def _cap(*, capability_id, operation_class, establishes, purpose, max_requests,
         methods, evidence_contract, approval_requirements,
         authorization_requirements, anchored_patterns,
         credential_policy=_NO_CRED, redirect_policy=_REFUSE,
         fail_closed=(), forbidden=()) -> AuthorizedOperationCapability:
    return AuthorizedOperationCapability(
        capability_id=capability_id,
        operation_class=operation_class,
        establishes=tuple(establishes),
        purpose=purpose,
        max_requests=max_requests,
        methods=tuple(methods),
        credential_policy=credential_policy,
        redirect_policy=redirect_policy,
        evidence_contract=tuple(evidence_contract),
        approval_requirements=tuple(approval_requirements),
        authorization_requirements=tuple(authorization_requirements),
        fail_closed_conditions=_COMMON_FAIL_CLOSED + tuple(fail_closed),
        forbidden=_COMMON_FORBIDDEN + tuple(forbidden),
        anchored_patterns=tuple(anchored_patterns),
    )


CAPABILITIES: Tuple[AuthorizedOperationCapability, ...] = (
    _cap(
        capability_id="controlled_principal_object_observation",
        operation_class=OperationClass.DIFFERENTIAL_PAIR,
        establishes=["object_identifier"],
        purpose="Observe whether one object value selects principal-scoped content, "
                "by issuing the same authorized request under two distinct principals.",
max_requests=2,
          methods=["GET"],
          # The pair is two DISTINCT authorized principals on one object, so it
          # carries the operator's credential for each side: without this, the
          # reference the campaign prepares is dropped at
          # ``_credential_reference_for`` and both requests go out anonymous,
          # which this contract's own fail-closed declares worthless.
          credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
          evidence_contract=(
              "both requests' target url and method",
              "both responses' status and bounded body prefix",
              "distinct principal identity for each request",
              "the differing content that establishes principal scoping",
          ),
        approval_requirements=(
            "operator approves both principals explicitly",
            "operator approves the exact object value",
            "operator approves the 2-request budget",
        ),
        authorization_requirements=(
            "one authorization per principal; never one authorization for the pair",
            "scope pinned to the single asset containing the object value",
            "no credential reuse across principals",
        ),
        fail_closed=(
            "identical responses under distinct principals establish no object identifier",
            "a 403 or 401 on either principal establishes denial, not object scoping",
        ),
        forbidden=(
            "must not enumerate object values beyond the one approved",
            "must not attempt to access another principal's data",
        ),
        anchored_patterns=["object_principal_differential"],
    ),
    _cap(
        capability_id="controlled_principal_differential_observation",
        operation_class=OperationClass.DIFFERENTIAL_PAIR,
        establishes=["authorization_context"],
        purpose="Observe whether access to one resource is decided by principal, "
                "by comparing two authorized outcomes on the same target.",
max_requests=2,
          methods=["GET"],
          # Two DISTINCT authorized principals is the whole operation, so each
          # side carries the operator's own credential reference.  Declaring the
          # pair credential-free made its contract unsatisfiable: the prepared
          # reference was dropped at ``_credential_reference_for`` and the
          # differential ran as two anonymous requests, which the fail-closed
          # below says establishes nothing.
          credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
          evidence_contract=(
              "both requests' target url and method",
              "both responses' status and bounded body prefix",
              "distinct principal identity and distinct authorization for each",
              "the differing authorized outcome",
          ),
        approval_requirements=(
            "operator approves both principals and the single target",
            "operator approves the 2-request budget",
        ),
        authorization_requirements=(
            "one authorization per principal",
            "scope pinned to the single target asset",
        ),
        fail_closed=(
            "a status difference alone is not an authorization context without a "
            "content difference",
            "an anonymous observation establishes no principal scope",
        ),
        forbidden=(
            "must not infer authorization from role names, labels or endpoint naming",
        ),
        anchored_patterns=["privilege_differential", "workflow_authorization"],
    ),
    _cap(
        capability_id="controlled_mutation_field_observation",
        operation_class=OperationClass.MUTATION_OBSERVATION,
        establishes=["field_semantics", "mutation_input"],
        purpose="Observe whether a submitted field is interpreted server-side, by "
                "submitting one approved field and observing a state change.",
        max_requests=2,
        methods=["POST", "PUT", "PATCH"],
        evidence_contract=(
            "the mutation request's method, target and submitted field set",
            "the response status and bounded body prefix",
            "a before-state and after-state observation proving server-side effect",
        ),
        approval_requirements=(
            "operator approves the exact field set submitted",
            "operator approves the exact value submitted",
            "operator approves the state-change observation",
        ),
        authorization_requirements=(
            "one authorization for the mutation and one for the state observation",
            "scope pinned to the single accepting endpoint",
        ),
        fail_closed=(
            "a field echoed but not interpreted establishes nothing",
            "a rejected mutation establishes no field semantics",
            "a state change attributable to another cause establishes nothing",
        ),
        forbidden=(
            "must not submit arbitrary or fuzzed field sets",
            "must not modify data the operator did not approve",
        ),
        anchored_patterns=["mutation_field_semantics"],
    ),
    _cap(
        capability_id="controlled_duplicate_parameter_observation",
        operation_class=OperationClass.MUTATION_OBSERVATION,
        establishes=["duplicate_parameter_semantics"],
        purpose="Observe which occurrence of a duplicated query key the server binds, "
                "by issuing one approved request containing the duplicate.",
        max_requests=1,
        methods=["GET"],
        evidence_contract=(
            "the request's url containing the duplicated key exactly as submitted",
            "the response status and bounded body prefix",
            "the response evidence revealing which occurrence was bound",
        ),
        approval_requirements=(
            "operator approves the exact key and the exact duplicated values",
            "operator approves the 1-request budget",
        ),
        authorization_requirements=(
            "one authorization for the single duplicated request",
            "scope pinned to the single endpoint",
        ),
        fail_closed=(
            "a response that cannot distinguish the bound occurrence establishes nothing",
            "a duplicate present only in source text establishes nothing",
        ),
        forbidden=(
            "must not fuzz other keys on the endpoint",
            "must not repeat the request to compensate for an ambiguous response",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        # The fourteenth contract.  This is the evidence-driven follow-up
        # of the duplicate-parameter observation: the query key and path
        # are not operator-chosen, they are named by the campaign's own
        # retained response evidence (an observed link whose URL carries
        # the parameter), so the second observation tests the binding
        # semantics of a parameter the application itself uses rather
        # than repeating the first pass's operator-chosen key.
        capability_id="controlled_evidence_parameter_observation",
        operation_class=OperationClass.MUTATION_OBSERVATION,
        establishes=["evidence_parameter_semantics"],
        purpose="Observe which occurrence of a duplicated query key the server binds "
                "for a parameter the campaign's own retained evidence observed the "
                "application passing, on the path where it was observed.",
        max_requests=1,
        methods=["GET"],
        evidence_contract=(
            "the retained observation that names the query key and its path, "
            "recorded with the derivation",
            "the request's url containing the duplicated key exactly as submitted",
            "the response status and bounded body prefix",
            "the response evidence revealing which occurrence was bound",
        ),
        approval_requirements=(
            "operator approves that the query key and target path come from "
            "the campaign's retained evidence, with the derivation's "
            "provenance on record",
            "operator approves the exact key, path and the exact duplicated values",
            "operator approves the 1-request budget",
        ),
        authorization_requirements=(
            "one authorization for the single duplicated request",
            "scope pinned to the single endpoint",
        ),
        fail_closed=(
            "a query key not named by the campaign's own retained evidence "
            "establishes nothing and must not be derived",
            "a response that cannot distinguish the bound occurrence establishes nothing",
        ),
        forbidden=(
            "must not fuzz other keys on the endpoint",
            "must not repeat the request to compensate for an ambiguous response",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        # The fifteenth contract.  The differential pair of the
        # duplicate-parameter observation: two approved requests to the
        # same canonical target with the two query occurrences SWAPPED.
        # The contract's own ceiling is 2, so the second request is the
        # derived follow-up rather than a re-run of the first: the pair
        # distinguishes a positional binding (both responses identical)
        # from a value-dependent binding (the responses differ in a
        # derived fact), which is the differential a captured response
        # observation pair can honestly assert.
        capability_id="controlled_duplicate_binding_differential",
        operation_class=OperationClass.MUTATION_OBSERVATION,
        establishes=["duplicate_binding_differential"],
        purpose="Observe whether a duplicated query key binds positionally or by "
                "value, by issuing two approved requests to the same target "
                "with the two occurrences swapped.",
        max_requests=2,
        methods=["GET"],
        evidence_contract=(
            "both requests' urls with the duplicated key exactly as submitted",
            "the two responses' derived observation facts",
            "the differential comparison between the two responses",
        ),
        approval_requirements=(
            "operator approves the exact key and the exact two values",
            "operator approves both requests' targets",
            "operator approves the 2-request budget",
        ),
        authorization_requirements=(
            "one authorization for the pair",
            "scope pinned to the single endpoint both requests reach",
        ),
        fail_closed=(
            "a response that cannot distinguish the bound occurrence "
            "establishes nothing",
            "identical derived facts establish a positional binding only "
            "when both requests reached the same canonical target",
        ),
        forbidden=(
            "must not fuzz other keys on the endpoint",
            "must not repeat a request with identical inputs to compensate "
            "for an ambiguous response",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        capability_id="controlled_workflow_state_observation",
        operation_class=OperationClass.STATE_SEQUENCE,
        establishes=["workflow_state"],
        purpose="Observe that a workflow state is enforced, by reaching a response "
                "only obtainable in that state.",
        max_requests=2,
        methods=["GET"],
        evidence_contract=(
            "the request that reached the state-specific response",
            "the response status and bounded body prefix",
            "an observation proving the state is enforced rather than merely named",
        ),
        approval_requirements=(
            "operator approves the workflow position being observed",
            "operator approves the state-specific target",
        ),
        authorization_requirements=(
            "one authorization per workflow position",
            "scope pinned to the workflow's asset",
        ),
        fail_closed=(
            "a state named in a static page establishes no enforced state",
            "a response reachable in any state establishes no state specificity",
        ),
        forbidden=(
            "must not manipulate workflow state to force a transition",
        ),
        anchored_patterns=["workflow_authorization"],
    ),
    _cap(
        capability_id="controlled_state_transition_observation",
        operation_class=OperationClass.STATE_SEQUENCE,
        establishes=["state_transition"],
        purpose="Observe one application-acknowledged state transition by capturing "
                "before-state, the transition request and after-state.",
        max_requests=3,
        methods=["GET", "POST"],
        evidence_contract=(
            "the before-state observation",
            "the transition request's method, target and submitted content",
            "the after-state observation proving the transition took effect",
        ),
        approval_requirements=(
            "operator approves the exact transition submitted",
            "operator approves the before/after observations",
            "operator approves the 3-request budget",
        ),
        authorization_requirements=(
            "one authorization for the transition and one per observation",
            "scope pinned to the workflow's asset for the whole sequence",
        ),
        fail_closed=(
            "an after-state indistinguishable from the before-state establishes no "
            "transition",
        ),
        forbidden=(
            "must not chain transitions beyond the one approved",
            "must not use the transition to escalate privilege",
        ),
        anchored_patterns=["workflow_authorization", "bounded_race"],
    ),
    _cap(
        capability_id="controlled_callback_input_observation",
        operation_class=OperationClass.FETCH_EFFECT,
        establishes=["callback_input"],
        purpose="Observe whether the application acts on a submitted value as a "
                "callback or fetch input, using one approved non-pivoting value.",
        max_requests=2,
        methods=["POST", "GET"],
        evidence_contract=(
            "the request carrying the approved value",
            "the response status and bounded body prefix",
            "an observation attributable to the server's own action on the value",
        ),
        approval_requirements=(
            "operator approves the exact callback value submitted",
            "operator approves the observation point",
        ),
        authorization_requirements=(
            "one authorization for the submission and one for the observation",
            "scope pinned to the single accepting endpoint",
        ),
        fail_closed=(
            "an effect with an alternative client-side explanation establishes nothing",
            "a value reflected but not acted upon establishes nothing",
        ),
        forbidden=(
            "must not point the value at internal networks, metadata services or "
            "non-approved hosts",
            "must not use credentials in the callback value",
            "must not pivot through the callback to another asset",
        ),
        anchored_patterns=["server_side_fetch"],
    ),
    _cap(
        capability_id="controlled_reflection_context_observation",
        operation_class=OperationClass.FETCH_EFFECT,
        establishes=["reflection_context_semantics"],
        purpose="Establish whether a reflected input is rendered into an "
                "executable context, through one bounded benign marker.",
        max_requests=2,
        methods=["GET"],
        evidence_contract=(
            "the request carrying the benign structural marker",
            "an observation attributable to the response's own rendering "
            "of the reflected value",
            "the bounded evidence that distinguishes a rendered reflection "
            "from an escaped one",
        ),
        approval_requirements=(
            "operator approves the exact marker value",
            "operator approves the observation point",
        ),
        authorization_requirements=(
            "one authorization for the marker request and one for the "
            "baseline it is compared against",
            "scope pinned to the single endpoint",
        ),
        fail_closed=(
            "a marker reflected without changing the derived structure "
            "establishes nothing about its rendering context",
            "an escaped or absent marker establishes an escaped reflection",
        ),
        forbidden=(
            "must not fuzz parameters or payloads",
            "must not send a payload that executes on retrieval",
            "must not exceed the one marker request",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        capability_id="controlled_server_side_fetch_observation",
        operation_class=OperationClass.FETCH_EFFECT,
        establishes=["server_side_fetch_semantics"],
        purpose="Observe a server-side fetch caused by an approved value, through one "
                "bounded non-pivoting observation.",
        max_requests=2,
        methods=["POST", "GET"],
        evidence_contract=(
            "the request carrying the approved fetch input",
            "an observation attributable to the server's own fetch behaviour",
            "the bounded evidence that distinguishes server-side from client-side",
        ),
        approval_requirements=(
            "operator approves the exact input value",
            "operator approves the observation point",
        ),
        authorization_requirements=(
            "one authorization for the input request and one for the observation",
            "scope pinned to the single endpoint",
        ),
        fail_closed=(
            "a client-side redirect or navigation establishes nothing",
            "a static asset fetch establishes nothing",
        ),
        forbidden=(
            "must not scan internal networks",
            "must not probe cloud metadata services",
            "must not exploit SSRF",
        ),
        anchored_patterns=["server_side_fetch"],
    ),
    _cap(
        capability_id="controlled_graphql_mutation_observation",
        operation_class=OperationClass.MUTATION_OBSERVATION,
        establishes=["graphql_mutation"],
        purpose="Observe one approved GraphQL mutation operation and its executed "
                "write effect.",
        max_requests=2,
        methods=["POST"],
        evidence_contract=(
            "the GraphQL request's endpoint, operation name and input",
            "the response status and bounded body prefix",
            "an observation proving the write was executed",
        ),
        approval_requirements=(
            "operator approves the exact operation name and input",
            "operator approves the write-effect observation",
        ),
        authorization_requirements=(
            "one authorization for the mutation and one for the effect observation",
            "scope pinned to the GraphQL endpoint's asset",
        ),
        fail_closed=(
            "a query operation establishes no mutation",
            "a rejected mutation establishes nothing",
        ),
        forbidden=(
            "must not autonomously introspect the schema",
            "must not batch unapproved operations",
        ),
        anchored_patterns=["graphql_mutation"],
    ),
    _cap(
        capability_id="controlled_graphql_schema_acquisition",
        operation_class=OperationClass.SCHEMA_ACQUISITION,
        establishes=["graphql_input_definition", "graphql_schema_context"],
        purpose="Acquire schema evidence containing an input type definition, from "
                "the application's own schema and only where the operator approves "
                "the acquisition method.",
        max_requests=1,
        methods=["POST"],
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        evidence_contract=(
            "the schema evidence document or bounded response",
            "attribution of the schema to the application's own endpoint",
            "the input type definition the evidence contains",
        ),
        approval_requirements=(
            "operator approves the acquisition method explicitly",
            "operator approves the endpoint queried",
        ),
        authorization_requirements=(
            "one authorization for the acquisition",
            "scope pinned to the application's own schema source",
        ),
        fail_closed=(
            "schema evidence not attributable to the application establishes nothing",
            "a partial schema yields only the definitions it contains; nothing is "
            "inferred about absent fields",
        ),
        forbidden=(
            "must not autonomously introspect arbitrary targets",
            "must not enumerate operations beyond the approved acquisition",
        ),
        anchored_patterns=["graphql_mutation"],
    ),
    _cap(
        # The eleventh contract.  ``race_budget`` stays DESIGN-ONLY (spec section
        # 21): the contract is complete so a future authorized burst has exact
        # bounds to be approved against, but no live concurrency is permitted and
        # none is implemented here.
        capability_id="controlled_bounded_race_observation",
        operation_class=OperationClass.BOUNDED_BURST,
        establishes=["race_budget"],
        purpose="Retain an explicitly bounded, single-purpose burst observation "
                "and the deterministic outcome that reveals whether a shared "
                "state transition raced.",
        max_requests=2,
        methods=["POST"],
        evidence_contract=(
            "the explicit request budget fixed in advance and never exceeded",
            "the before-state and after-state observations of the transition",
            "one deterministic outcome observation attributable to the burst",
        ),
        approval_requirements=(
            "operator approves the exact burst size and the single transition",
            "operator approves the fixed request budget in advance",
        ),
        authorization_requirements=(
            "one authorization covering the whole bounded burst as one operation",
            "scope pinned to the single transition endpoint",
        ),
        fail_closed=(
            "an outcome that cannot distinguish a race from sequential handling establishes nothing",
            "a budget exceeded by even one request invalidates the whole observation",
        ),
        forbidden=(
            "must not exceed the approved burst size under any circumstance",
            "must not race against any other endpoint or transition",
            "must not use concurrency to widen scope",
        ),
        anchored_patterns=["bounded_race"],
    ),
    _cap(
        # The twelfth contract and the first GET-based schema acquisition.  The
        # registry invariant binds AUTHORIZED_INPUT_ONLY credentials to the
        # SCHEMA_ACQUISITION class, and until now the only such capability was
        # the POST-only GraphQL introspection, so no campaign travelling the
        # envelope (GET/HEAD only) could ever carry a credential.  This one is
        # the GET counterpart: an authorized read of a schema document the
        # program itself documents, never an autonomous scan for one.
        capability_id="controlled_openapi_schema_observation",
        operation_class=OperationClass.SCHEMA_ACQUISITION,
        establishes=["openapi_schema_document"],
        purpose="Acquire the program's own OpenAPI/Swagger schema document by an "
                "authorized GET, only where the operator approves the "
                "acquisition method and supplies a legitimate credential for "
                "the exact schema resource.",
        max_requests=1,
        methods=["GET"],
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        evidence_contract=(
            "the schema document or bounded response acquired by the GET",
            "attribution of the schema to the application's own schema resource",
            "the credential principal under which the acquisition ran",
        ),
        approval_requirements=(
            "operator approves the acquisition method explicitly",
            "operator approves the exact schema resource URL",
            "operator approves the credential principal used for the acquisition",
        ),
        authorization_requirements=(
            "one authorization for the acquisition",
            "scope pinned to the application's own schema resource",
            "a credential supplied by the operator for this acquisition only, "
            "never reused across principals or programs",
        ),
        fail_closed=(
            "schema evidence not attributable to the application establishes nothing",
            "an acquisition without an authorized credential establishes nothing",
            "a partial schema yields only the paths it contains; nothing is "
            "inferred about absent endpoints",
        ),
        forbidden=(
            "must not autonomously introspect arbitrary targets",
            "must not probe paths beyond the acquired schema document",
            "must not enumerate endpoints the program does not document",
        ),
        anchored_patterns=["openapi_schema"],
    ),
    _cap(
        # The authenticated hunt's read primitive.  Once a program's own
        # schema names its endpoints, this is how an operator observes what one
        # of those endpoints does for the caller: a single authorized GET under
        # the operator's own credential.  It is deliberately NOT a differential
        # pair -- only one principal is available -- and it never requests
        # another user's resource; the authorization semantics are established
        # from the caller's own legitimately-held identifiers alone.
        capability_id="controlled_authenticated_endpoint_observation",
        operation_class=OperationClass.AUTHENTICATED_RESOURCE_OBSERVATION,
        establishes=["endpoint_authorization_shape"],
        purpose="Observe the authorization semantics one program-documented "
                "endpoint exhibits for the caller, by one authorized GET under "
                "the operator's own credential, requesting only the caller's "
                "own resources.",
        max_requests=1,
        methods=["GET"],
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        evidence_contract=(
            "the endpoint's response shape for the caller's own request",
            "the documented endpoint template the observation targets",
            "the credential principal under which the observation ran",
            "that only the caller's own resource identifiers were requested",
        ),
        approval_requirements=(
            "operator approves the exact documented endpoint to observe",
            "operator approves the credential principal used for the "
            "observation",
            "operator approves the 1-request budget for the observation",
        ),
        authorization_requirements=(
            "one authorization for the observation",
            "scope pinned to the program's own documented API assets",
            "a credential supplied by the operator for this observation only, "
            "never reused across principals or programs",
            "the endpoint must be named by the program's own documentation",
        ),
        fail_closed=(
            "an observation without an authorized credential establishes "
            "nothing",
            "an endpoint the program does not document establishes nothing",
            "another user's resource identifier is never requested; refusing "
            "to request it establishes nothing about cross-user access",
            "an endpoint outside the pinned scope invalidates the observation",
        ),
        forbidden=(
            "must not request another user's resource identifiers",
            "must not guess, enumerate or brute force any identifier",
            "must not observe an endpoint the program does not document",
            "must not infer authorization semantics for endpoints not "
            "observed",
            "must not use the observation to reach another principal's data",
        ),
        anchored_patterns=["authenticated_resource_authorization"],
    ),
    _cap(
        capability_id="controlled_public_surface_observation",
        operation_class=OperationClass.PUBLIC_SURFACE_OBSERVATION,
        establishes=["application_surface"],
        purpose="Read one in-scope asset's own root page to learn the "
                "same-origin endpoints, query parameter names, GET forms and "
                "workflow actions the application itself declares, recording "
                "each item's evidence identity, extractor, confidence and "
                "eligibility reason.  The operation establishes structure, "
                "never a vulnerability semantic.",
        max_requests=1,
        methods=["GET"],
        evidence_contract=(
            "the exact in-scope target URL and its response status",
            "the same-origin endpoints and parameter names the response named",
            "the extractor and source evidence identity for every item",
            "the confidence and eligibility reason for every item",
            "the authorization and request identity under which it was read",
        ),
        approval_requirements=(
            "operator approves the exact in-scope asset and root path",
            "operator approves the 1-request budget",
        ),
        authorization_requirements=(
            "one authorization for the observation",
            "scope pinned to the program's current in-scope asset",
            "no credential: the surface observation is public and anonymous",
        ),
        fail_closed=(
            "a response that names no same-origin item yields an empty surface",
            "a cross-origin link, static asset path or placeholder is discarded",
            "an item without evidence identity, extractor and confidence is "
            "discarded",
            "a surface never authorizes a request; every follow-up needs its "
            "own exact approval and provenance",
        ),
        forbidden=(
            "must not crawl, recurse or follow a discovered link",
            "must not request any endpoint other than the approved root path",
            "must not submit a form or send a parameter",
            "must not treat a discovered path or parameter as authorization",
            "must not infer a workflow position or object identifier",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        capability_id="controlled_browser_discovery",
        operation_class=OperationClass.BROWSER_DISCOVERY,
        establishes=["browser_application_surface"],
        purpose="Load one in-scope application page in an isolated browser "
                "profile, execute its JavaScript, and observe only the "
                "same-origin GET/HEAD requests, JSON shapes, DOM forms and "
                "links it issues.  Third-party requests, form submissions, "
                "clicks and state-changing methods are blocked and recorded.",
        max_requests=1,
        methods=["GET"],
        evidence_contract=(
            "the exact in-scope seed URL and the final same-origin URL",
            "every allowed same-origin request: URL with query values "
            "stripped, method, resource type, status and content type",
            "every blocked request: origin/method and the policy that blocked it",
            "the DOM forms, links and JSON field paths the application declares",
            "the isolated-profile principal context (anonymous, no personal "
            "profile, cookies or credentials)",
            "the source page, extractor, confidence and eligibility reason "
            "for every surface item",
            "the exact network-request count and its bound",
        ),
        approval_requirements=(
            "operator approves the exact seed path and browser journey bounds",
            "operator approves the maximum network requests for the journey",
        ),
        authorization_requirements=(
            "one authorization for the browser journey",
            "scope pinned to the program's current in-scope asset",
            "the browser profile is isolated and anonymous; no personal "
            "cookies or sessions",
            "only same-origin GET/HEAD requests are allowed; all other "
            "methods and origins are blocked before transport",
        ),
        fail_closed=(
            "a third-party request is blocked and never reaches the network",
            "a POST/PUT/PATCH/DELETE/form submission is blocked and recorded",
            "a browser journey that exceeds its network bound is stopped",
            "a response body is parsed only for field names; raw bodies, "
            "tokens and secret query values are never persisted",
            "a browser observation authorizes no mutation and no Phase 31 "
            "request",
        ),
        forbidden=(
            "must not use a personal browser profile or personal cookies",
            "must not click state-changing controls or submit forms",
            "must not allow third-party origins or credential-bearing requests",
            "must not persist raw bodies, tokens, cookies or secret values",
            "must not treat a browser-observed request as authorization",
            "must not widen scope or exceed the approved network bound",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
    _cap(
        capability_id="controlled_public_endpoint_observation",
        operation_class=OperationClass.PUBLIC_SURFACE_OBSERVATION,
        establishes=["application_endpoint_surface"],
        purpose="Read one same-origin endpoint that the application itself "
                "named in an earlier authorized response, to learn the "
                "parameters and GET forms that endpoint declares.  The "
                "endpoint and the source observation are part of the "
                "operation's provenance; the read is one approved endpoint "
                "and nothing is recursively followed or guessed.",
        max_requests=1,
        methods=["GET"],
        evidence_contract=(
            "the exact same-origin endpoint the application named",
            "the source response that named it, with program, request and "
            "authorization identity",
            "the parameters and GET forms the endpoint's own response declares",
            "the extractor, confidence and eligibility reason for each item",
        ),
        approval_requirements=(
            "operator approves the exact endpoint and the source evidence",
            "operator approves the 1-request budget",
        ),
        authorization_requirements=(
            "one authorization for the observation",
            "scope pinned to the program's current in-scope asset",
            "the endpoint must already be named by an authorized response",
            "no credential: the endpoint observation is public and anonymous",
        ),
        fail_closed=(
            "an endpoint no authorized response named is refused",
            "a cross-origin endpoint is discarded",
            "a response that declares no parameter yields an empty surface",
            "the read never follows a redirect or a newly discovered link",
        ),
        forbidden=(
            "must not crawl, recurse or follow a link",
            "must not request any endpoint other than the approved one",
            "must not submit a form or send a parameter",
            "must not treat the source link as authorization",
        ),
        anchored_patterns=["duplicate_parameter"],
    ),
)

CAPABILITY_INDEX: Dict[str, AuthorizedOperationCapability] = {
    item.capability_id: item for item in CAPABILITIES
}


def capability_for_semantic_type(semantic_type: str) -> AuthorizedOperationCapability | None:
    """The single capability contract that may establish a type, or None."""
    matches = [item for item in CAPABILITIES if semantic_type in item.establishes]
    if len(matches) > 1:
        raise ValueError("ambiguous capability for semantic type: " + semantic_type)
    return matches[0] if matches else None


def requirement_for_semantic_type(semantic_type: str, anchored_pattern: str
                                  ) -> OperationEvidenceRequirement | None:
    """Turn one missing semantic type into a precise evidence requirement.

    Returns None when no capability exists for the type, which is the honest
    signal that the type is DESIGN-ONLY rather than merely unexecuted.
    """
    capability = capability_for_semantic_type(semantic_type)
    if capability is None:
        return None
    from agent.offline_snapshots import _canonical
    material = {"schema": CAPABILITY_SCHEMA_VERSION, "semantic_type": semantic_type,
                "capability_id": capability.capability_id,
                "anchored_pattern": anchored_pattern}
    requirement_id = "oreq-" + sha256(_canonical(material)).hexdigest()[:16]
    return OperationEvidenceRequirement(
        requirement_id=requirement_id,
        capability_id=capability.capability_id,
        operation_class=capability.operation_class,
        establishes=capability.establishes,
        purpose=capability.purpose,
        evidence_contract=capability.evidence_contract,
        approval_requirements=capability.approval_requirements,
        authorization_requirements=capability.authorization_requirements,
        max_requests=capability.max_requests,
        methods=capability.methods,
        credential_policy=capability.credential_policy.value,
        redirect_policy=capability.redirect_policy.value,
        fail_closed_conditions=capability.fail_closed_conditions,
        forbidden=capability.forbidden,
        anchored_pattern=anchored_pattern,
    )


def requirements_for_pattern(pattern_name: str, missing_types: Tuple[str, ...]
                             ) -> Tuple[OperationEvidenceRequirement, ...]:
    """One precise requirement per missing type of one pattern."""
    out = []
    for semantic_type in sorted(set(missing_types)):
        requirement = requirement_for_semantic_type(semantic_type, pattern_name)
        if requirement is not None:
            out.append(requirement)
    return tuple(sorted(out, key=lambda r: r.requirement_id))


def validate_capabilities() -> Tuple[str, ...]:
    """Fail-closed consistency check of the capability registry itself."""
    violations = []
    seen = set()
    for item in CAPABILITIES:
        if item.capability_id in seen:
            violations.append("duplicate capability id: " + item.capability_id)
        seen.add(item.capability_id)
        for established in item.establishes:
            owners = [other.capability_id for other in CAPABILITIES
                      if established in other.establishes]
            if len(owners) > 1:
                violations.append("semantic type " + established
                                  + " owned by multiple capabilities: "
                                  + ",".join(sorted(owners)))
    # Every capability must correspond to a contract in the vocabulary.
    from agent.semantic_vocabulary_contract import VOCABULARY_INDEX, ProducerStatus
    for item in CAPABILITIES:
        for established in item.establishes:
            entry = VOCABULARY_INDEX.get(established)
            if entry is None:
                violations.append("capability establishes a type outside the vocabulary: "
                                  + established)
            elif entry.producer_status is not ProducerStatus.EVIDENCE_REQUIRED and \
                    entry.operation_capability != item.capability_id:
                violations.append("capability exists for a type not marked "
                                  "EVIDENCE-REQUIRED and not contract-bound to it: "
                                  + established)
            elif entry.operation_capability != item.capability_id:
                violations.append("capability id does not match the vocabulary contract: "
                                  + established)
    return tuple(violations)


def to_dict() -> dict:
    return {
        "schema_version": CAPABILITY_SCHEMA_VERSION,
        "policy_version": CAPABILITY_POLICY_VERSION,
        "rule_version": CONTRACT_RULE_VERSION,
        "capabilities": [item.to_dict() for item in sorted(
            CAPABILITIES, key=lambda c: c.capability_id)],
        "violations": validate_capabilities(),
    }
