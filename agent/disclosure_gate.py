"""The disclosure gate: what may leave the machine, decided before it leaves.

Directive amendment §7 is explicit that a nicer UI does not make data
handling safe: before project context is sent to an external model provider,
data minimisation, redaction and configurable disclosure rules must apply,
and secrets or private target data must not be sent merely because a provider
is available.

This module is that gate, and it sits **inside the model gateway** rather
than in each caller: a rule enforced by discipline is a rule that fails the
first time someone is in a hurry.

WHAT THE GATE DOES, in order:

1. **Redacts** secret-shaped tokens (the same vocabulary the rest of the
   runtime uses, from :mod:`agent.secret_redaction`) -- a credential that
   reached a prompt is masked before the request is built.
2. **Removes categories the policy does not allow**: target URLs and
   hostnames, evidence bodies, envelope material, and program identifiers are
   each removable independently, so an operator can allow a synthetic
   benchmark's own content while keeping a real campaign's scope out.
3. **Bounds** the payload length, so an unbounded context cannot be shipped
   whole.
4. **Records what it removed** -- the categories and counts, never the
   values -- as a warning the caller and the operator interface can read.

A refusal is total: when the policy allows nothing that the prompt consists
of, the outcome says so with its reason, and the caller decides whether a
model call is still worth making.  The gate never invents replacement content
to keep a request alive.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, FrozenSet, Mapping, Tuple

from agent.secret_redaction import redact_secrets

__all__ = [
    "CATEGORIES", "DisclosureOutcome", "DisclosurePolicy", "DEFAULT_POLICY",
    "BENCHMARK_POLICY", "apply_disclosure", "describe_policy",
    "validate_disclosure_contract",
]

DISCLOSURE_SCHEMA_VERSION = "bbh-disclosure-gate-v1"

#: The categories the gate knows how to remove.
CATEGORIES: Tuple[str, ...] = (
    "target_url",       # an absolute URL toward a real asset
    "hostname",         # a bare host that names a real asset
    "evidence_body",    # retained evidence content (response bodies, records)
    "envelope",         # authorization material and its contents
    "program",          # program identifiers and names
    "credential_name",  # the *names* of configuration entries that hold secrets
)

#: The default: nothing identifiable leaves the machine.  An operator widens
#: this deliberately, in configuration, per deployment.
DEFAULT_POLICY_CATEGORIES: FrozenSet[str] = frozenset()

_URL_RE = re.compile(r"https?://[^\s\"'>]+")
#: A bare host: labels separated by dots with a plausible TLD.  Deliberately
#: conservative -- ``localhost`` and single labels are not matched, because
#: they name no external asset.
_HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
                      r"(?:com|net|org|io|dev|test|app|cloud|ai|co|me|ly|sh|xyz)"
                      r"\b(?::\d+)?", re.IGNORECASE)

#: Markers that a text is retained evidence or authorization material rather
#: than an operator's own instruction.
_EVIDENCE_MARKERS = ("response body", "retained evidence", "observed_links",
                     "external-evidence", "evidence_body", "source_result_id")
_ENVELOPE_MARKERS = ("authorization envelope", "envelope_id", "approved_target",
                     "scope_fingerprint", "approval_reference", "authorized_targets")

#: The names of configuration entries that hold secrets.
_CREDENTIAL_NAME_RE = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")

#: The bound on an outbound payload.
DEFAULT_MAX_CHARS = 12000


@dataclass(frozen=True)
class DisclosurePolicy:
    """What may leave the machine, and how much of it."""

    allowed: FrozenSet[str] = DEFAULT_POLICY_CATEGORIES
    max_chars: int = DEFAULT_MAX_CHARS
    redact_secrets: bool = True

    def allows(self, category: str) -> bool:
        return category in self.allowed

    def to_dict(self) -> dict:
        return {
            "schema_version": DISCLOSURE_SCHEMA_VERSION,
            "allowed": sorted(self.allowed),
            "max_chars": self.max_chars,
            "redact_secrets": self.redact_secrets,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "DisclosurePolicy":
        allowed = payload.get("allowed") or []
        if isinstance(allowed, str):
            allowed = [part.strip() for part in allowed.split(",")
                       if part.strip()]
        known = frozenset(str(item) for item in allowed) & frozenset(CATEGORIES)
        return cls(allowed=known,
                   max_chars=int(payload.get("max_chars", DEFAULT_MAX_CHARS)
                                 or DEFAULT_MAX_CHARS),
                   redact_secrets=bool(payload.get("redact_secrets", True)))


#: The policy the synthetic benchmark uses for its own tasks: the tasks are
#: invented, their hosts are synthetic, and nothing about a real program is
#: present.  It is *not* a lighter default for anything else.
BENCHMARK_POLICY = DisclosurePolicy(
    allowed=frozenset({"target_url", "hostname"}),
    max_chars=DEFAULT_MAX_CHARS)


@dataclass(frozen=True)
class DisclosureOutcome:
    """What the gate produced, and what it removed to produce it."""

    text: str
    removed: Tuple[str, ...] = ()
    redacted: bool = False
    truncated: bool = False
    reason: str = ""

    @property
    def removed_anything(self) -> bool:
        return bool(self.removed) or self.redacted or self.truncated

    def to_dict(self) -> dict:
        return {
            "schema_version": DISCLOSURE_SCHEMA_VERSION,
            "removed_categories": list(self.removed),
            "secrets_redacted": self.redacted,
            "truncated": self.truncated,
            "reason": self.reason,
            # The categories are reported; the values never are.
            "values_disclosed": False,
        }


def _remove_marked(text: str, markers: Tuple[str, ...]) -> Tuple[str, int]:
    """Drop the marked regions, counting how much text they occupied.

    Every step operates on the *current* text: mixing an index from the
    modified text with a slice of the original is how a replacement loop
    stops making progress and never terminates.
    """
    removed = 0
    out = text
    for marker in markers:
        needle = marker.lower()
        while True:
            index = out.lower().find(needle)
            if index < 0:
                break
            end = out.find("\n", index)
            end = len(out) if end < 0 else end
            removed += end - index
            out = out[:index] + "[disclosure-removed]" + out[end:]
    return out, removed


def apply_disclosure(text: str, policy: DisclosurePolicy,
                     *, context_label: str = "") -> DisclosureOutcome:
    """Apply the policy to one outbound text.

    Redaction runs first and always: a secret-shaped token never survives,
    whatever the category policy says.  Categories are removed next, then the
    bound is applied.  What was removed is reported by name and count.
    """
    if not text:
        return DisclosureOutcome(text="", reason="nothing to disclose")
    out = str(text)
    removed: list = []
    if policy.redact_secrets:
        redacted_text = redact_secrets(out)
        redacted = redacted_text != out
        out = redacted_text
    else:  # pragma: no cover - the default is always on; a caller may opt out
        redacted = False
    if not policy.allows("target_url"):
        stripped, count = _remove_regex(out, _URL_RE)
        if count:
            removed.append("target_url")
        out = stripped
    if not policy.allows("hostname"):
        stripped, count = _remove_regex(out, _HOST_RE)
        if count:
            removed.append("hostname")
        out = stripped
    if not policy.allows("evidence_body"):
        stripped, count = _remove_marked(out, _EVIDENCE_MARKERS)
        if count:
            removed.append("evidence_body")
        out = stripped
    if not policy.allows("envelope"):
        stripped, count = _remove_marked(out, _ENVELOPE_MARKERS)
        if count:
            removed.append("envelope")
        out = stripped
    if not policy.allows("program"):
        # Program identifiers the project generates (camp-…, env-…, sem-…,
        # run-…) and the operator's own ids are removed unless allowed.
        stripped, count = _remove_regex(
            out, re.compile(r"\b(?:camp|env|sem|run|ireq|chain)-[a-z0-9]{6,}\b"))
        if count:
            removed.append("program")
        out = stripped
    if not policy.allows("credential_name"):
        stripped, count = _remove_regex(out, _CREDENTIAL_NAME_RE)
        if count:
            removed.append("credential_name")
        out = stripped
    truncated = False
    if policy.max_chars and len(out) > policy.max_chars:
        out = out[:policy.max_chars]
        truncated = True
    reason = ""
    if removed:
        reason = ("removed before egress: %s%s%s"
                  % (", ".join(sorted(set(removed))),
                     "; secrets redacted" if redacted else "",
                     "; truncated to %d characters" % policy.max_chars
                     if truncated else ""))
    elif redacted or truncated:
        reason = ("secrets redacted" if redacted else "") + \
                 ("; " if redacted and truncated else "") + \
                 ("truncated to %d characters" % policy.max_chars
                  if truncated else "")
    return DisclosureOutcome(text=out, removed=tuple(sorted(set(removed))),
                             redacted=redacted, truncated=truncated,
                             reason=reason or "%s disclosed under the policy"
                             % (context_label or "prompt"))


def _remove_regex(text: str, pattern: "re.Pattern[str]") -> Tuple[str, int]:
    matches = list(pattern.finditer(text))
    if not matches:
        return text, 0
    out = text
    for match in reversed(matches):
        out = out[:match.start()] + "[disclosure-removed]" + out[match.end():]
    return out, len(matches)


def describe_policy(policy: DisclosurePolicy) -> dict:
    """The policy as the operator interface shows it."""
    payload = policy.to_dict()
    payload["every_category"] = list(CATEGORIES)
    return payload


def validate_disclosure_contract() -> Tuple[str, ...]:
    """Self-check: the gate removes what it claims, and nothing else."""
    violations: list = []
    strict = DisclosurePolicy()
    # A bare hostname is checked separately from a URL, because a hostname
    # inside a removed URL is already gone: the URL rule must not be credited
    # with the hostname rule's work.
    bare = apply_disclosure("Classify the asset on alpha.example.com for "
                            "camp-abc123def", strict)
    if "hostname" not in bare.removed:
        violations.append("the strict policy did not remove hostname")
    outcome = apply_disclosure(
        "Classify this: https://alpha.example.com/x?page=1 for camp-abc123def "
        "with NVIDIA_BUILD_API_KEY and 'response body: <html>…</html>'",
        strict)
    # ``hostname`` is asserted on ``bare`` above: in a URL-containing text
    # the hostname is inside the removed URL and is already gone, so
    # demanding it here would credit the URL rule with the hostname rule.
    for expected in ("target_url", "program", "credential_name",
                     "evidence_body"):
        if expected not in outcome.removed:
            violations.append("the strict policy did not remove %s" % expected)
    if "alpha.example.com" in outcome.text or "camp-abc123def" in outcome.text:
        violations.append("a removed identifier survived in the text")
    if "disclosure-removed" not in outcome.text:
        violations.append("removal left no trace for the audit")
    permissive = DisclosurePolicy(allowed=frozenset(CATEGORIES))
    passthrough = apply_disclosure("https://alpha.example.com/x", permissive)
    if passthrough.text != "https://alpha.example.com/x":
        violations.append("an allowing policy changed the text")
    secret = "sk-probe-0123456789abcdef"
    gated = apply_disclosure("Authorization: %s" % secret, permissive)
    if secret in gated.text or not gated.redacted:
        violations.append("a secret survived redaction under any policy")
    return tuple(violations)
