"""Bounded, non-destructive redaction of secret-shaped values.

When a runtime failure carries a credential in its message -- an exception
that echoed an ``Authorization`` header, a provider error quoting its key, an
envelope builder refusing a token -- that message reaches the places an
operator and an auditor read: the supervisor's log, the orchestration journal,
the run record, an escalation to the operator inbox.  None of those may hold
the secret in the clear.

This module owns the project's secret-shape vocabulary in one place and
provides exactly one operation: mask the secret-shaped *tokens* inside a
string, leaving every other character untouched.

WHAT THE REDACTION IS, AND IS NOT.

It is structural: a token is masked when it *looks like a well-known
credential format* (a known prefix and enough length to be a real value) or
when it is the value half of an obvious credential assignment.  It is
therefore conservative in both directions -- it will not mask an ordinary
diagnostic word, and it will not catch every possible secret.  The guarantee
it gives is the one the runtime can actually give: a value that reaches a log
in a machine-recognisable credential shape is masked there.

It is non-destructive to context: only the secret-shaped tokens are replaced.
A failure message keeps every word that explains the failure, so redaction
never turns a diagnosable error into an unreadable one.
"""

from __future__ import annotations

import re
from typing import Iterable, Tuple

__all__ = [
    "REDACTION", "SECRET_SHAPED_PREFIXES", "contains_secret_assignment",
    "looks_like_secret", "redact_secrets", "redact_mapping",
    "validate_redaction_contract",
]

#: What a masked token is replaced with.  It says what happened without
#: holding, hinting at, or measuring the secret.
REDACTION = "⟨redacted:secret-shaped⟩"

#: Prefixes of well-known credential formats.  A token that starts with one
#: of these, with enough following characters to be a real value, is masked.
#: This is the single source of truth for the project's secret-shape
#: vocabulary: the operator-input store's refusal rule reads it from here,
#: so a value refused as a secret and a value redacted from a log agree on
#: what a secret looks like.
SECRET_SHAPED_PREFIXES: Tuple[str, ...] = (
    "sk-", "sk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xapp-", "AKIA", "ASIA", "AIza",
    "eyJ", "-----BEGIN", "hf_", "glpat-", "dop_v1_", "npm_", "pypi-AgEI",
    "Bearer ", "Basic ",
)

#: The minimum characters after a prefix before a token is treated as a
#: real value rather than a marker.  ``sk-`` alone is a shape, not a secret.
_MIN_SECRET_BODY = 8

#: Assignment forms where the right-hand side is a credential value:
#: ``api_key=sk-...``, ``"token": "ghp_..."``, ``key=…``.  The name is a
#: credential word, optionally prefixed by one qualifier segment (``api``,
#: ``auth``, ``secret`` …), and it must start at a word boundary: without
#: that, an ordinary ``monkey=1`` would be masked as a secret.
_ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![\w.\-])([\"']?(?:[a-z0-9]+[_\-])?"
    r"(?:api[_\-]?key|key|token|secret|password|passwd|credential|auth)"
    r"[a-z0-9_.\-]*[\"']?\s*[:=]\s*)([\"']?)([^\s\"',;]+)")

#: Authorization schemes and their following credential, matched before the
#: whitespace token scan (whose splitting would otherwise preserve the secret).
_SCHEME_CREDENTIAL_RE = re.compile(
    r"(?i)\b(bearer|basic)[ \t]+([^\s]+)")

#: A run of non-space characters, the unit the token scan works over.
_TOKEN_RE = re.compile(r"\S+")


def looks_like_secret(value: str) -> bool:
    """Whether a whole value is in a recognised credential shape.

    Same rule the operator-input store applies when it refuses an answer:
    the value as a whole starts with a known credential prefix.
    """
    text = str(value or "").strip()
    if not text:
        return False
    return any(text.startswith(prefix) for prefix in SECRET_SHAPED_PREFIXES)


#: Values that are plainly a reference to a secret held elsewhere rather than
#: the secret itself.  The operator-input store accepts these; refusing them
#: would make the documented "answer with the configuration entry name"
#: recovery impossible.  Each form must match the whole value, not appear
#: anywhere in it: ``abc$def`` is not a placeholder.
_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[^\s]+|"
    r"secret-ref:[^\s]+|ref:[^\s]+|<[^>\s]+>|\{\{[^}]+\}\})$",
    re.IGNORECASE)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(str(value or "").strip()))


def contains_secret_assignment(text: str) -> bool:
    """Whether ``text`` contains an obvious ``credential=value`` assignment.

    This is deliberately narrower than :func:`redact_secrets`: it is used to
    *refuse* an answer before storage, so it must not treat an ordinary
    ``target_path=/api/v2/openapi.json`` as a secret.  Only a credential-word
    on the left of ``:``/``=`` with a non-empty, non-placeholder value on the
    right counts.  A masked value is not an assignment of a secret (the
    secret is already gone), so a redacted message can still be stored.
    """
    if not text:
        return False
    value = str(text)
    for match in _ASSIGNMENT_RE.finditer(value):
        body = (match.group(3) or "").strip().strip("\"'")
        if not body:
            continue
        if body == REDACTION:
            # This match's value is already fully masked; keep scanning for
            # a second, unmasked assignment later in the same text.  A body
            # that merely contains the marker (``⟨redacted⟩hunter2``) is not
            # masked and must still be refused.
            continue
        if _is_placeholder(body):
            continue
        return True
    return False


def _mask_token(token: str) -> str:
    if len(token) < 8 and not looks_like_secret(token):
        return token
    for prefix in SECRET_SHAPED_PREFIXES:
        if token.startswith(prefix):
            body = token[len(prefix):]
            if len(body) >= _MIN_SECRET_BODY:
                # Keep the prefix when it is a scheme word (``Bearer``), so a
                # reader can still see the *kind* of credential without its
                # value; mask entirely for opaque prefixes.
                if prefix in ("Bearer ", "Basic "):
                    return prefix.strip() + " " + REDACTION
                return REDACTION
            return token
    return token


def redact_secrets(text: str) -> str:
    """Mask the secret-shaped tokens inside ``text``.

    Order matters: assignment forms are handled first, so
    ``api_key=sk-realvalue`` is masked as a whole rather than token by token,
    and a masked token is never re-scanned.  Everything else is scanned token
    by token, and a token that is not secret-shaped passes through unchanged.
    """
    if not text:
        return text
    value = str(text)
    value = _SCHEME_CREDENTIAL_RE.sub(
        lambda match: match.group(1) + " " + REDACTION, value)

    def _assignment(match: "re.Match[str]") -> str:
        head, quote, body = match.group(1), match.group(2), match.group(3)
        if not body:
            return match.group(0)
        if body == REDACTION:
            return match.group(0)          # already fully masked
        if _is_placeholder(body):
            return match.group(0)          # a reference, not a secret
        # Any non-empty credential assignment is masked, whatever its length:
        # the previous length floor let a short secret (``password=hunter2``)
        # through.  The value's closing quote, when there was one, is still in
        # the text after the match and must not be duplicated here.
        return "%s%s%s" % (head, quote, REDACTION)

    value = _ASSIGNMENT_RE.sub(_assignment, value)

    def _token(match: "re.Match[str]") -> str:
        token = match.group(0)
        # A token that is already (fully or partly) masked is left alone, so
        # a second pass is a no-op rather than a re-mask of the mask.
        if REDACTION in token:
            return token
        return _mask_token(token)

    return _TOKEN_RE.sub(_token, value)


def redact_mapping(payload: object) -> object:
    """Redact every string leaf of a mapping or sequence, in place of a copy.

    Applied to the dict-shaped payloads the runtime persists -- a journal
    event's ``result``, a run record's history entry -- so a secret that
    arrived inside a structured failure is masked there too.  Keys are never
    modified: a key names a field, and masking it would destroy the schema.
    """
    if isinstance(payload, str):
        return redact_secrets(payload)
    if isinstance(payload, dict):
        return {key: redact_mapping(value) for key, value in payload.items()}
    if isinstance(payload, (list, tuple)):
        return type(payload)(redact_mapping(item) for item in payload)
    return payload


def validate_redaction_contract() -> Tuple[str, ...]:
    """Self-check: the vocabulary and the masking behave as documented."""
    violations = []
    for prefix in SECRET_SHAPED_PREFIXES:
        if not prefix:
            violations.append("an empty secret prefix matches everything")
    probes = (
        "connection timed out to alpha.example.com",
        "the campaign ledger is inconsistent",
        "gate 7 refused: approval not recorded",
    )
    for probe in probes:
        if redact_secrets(probe) != probe:
            violations.append("redaction destroyed non-secret context: %s"
                              % probe)
    secret = "sk-probe-0123456789abcdef"
    if secret in redact_secrets("Authorization: %s" % secret):
        violations.append("a secret-shaped token survived redaction")
    # The refusal rule must catch an ordinary credential assignment without
    # treating an ordinary configuration value as one.
    if not contains_secret_assignment("password=hunter2"):
        violations.append("a password assignment was not recognised")
    if not contains_secret_assignment("api_key: abcdef123456"):
        violations.append("an api-key assignment was not recognised")
    if not contains_secret_assignment(
            "⟨redacted:secret-shaped⟩ password=hunter2"):
        violations.append("a masked value hid a later assignment")
    if not contains_secret_assignment(
            "password=⟨redacted:secret-shaped⟩hunter2"):
        violations.append("a partial mask bypassed assignment detection")
    if contains_secret_assignment("password=${DB_PASSWORD}"):
        violations.append("a whole placeholder was misread as a secret")
    if contains_secret_assignment("password=$DB_PASSWORD"):
        violations.append("a variable reference was misread as a secret")
    if contains_secret_assignment("target_path=/api/v2/openapi.json"):
        violations.append("a path assignment was misread as a credential")
    masked = redact_secrets("failed with password=hunter2 and password=again")
    if "hunter2" in masked or "again" in masked:
        violations.append("a short credential assignment survived redaction")
    return tuple(violations)
