"""Content-derived provenance identity for AI and evidence-bound artifacts.

Replay determinism requires that an artifact's identity be a function of its
*content*, never of its memory address, allocation order, or the process that
constructed it.  ``id(obj)`` and random UUIDs therefore cannot appear anywhere
a persisted identity is derived.

Two provenance classes are distinguished throughout the research loop:

* ``AI_ANALYSIS`` -- the artifact was produced by an AI analyst.  Its content
  is a proposal and is never authoritative evidence.
* ``DETERMINISTIC_EVIDENCE_BOUND`` -- the artifact was derived deterministically
  from retained evidence under a fixed rule, and re-derivation is enforced.

This module holds only identity derivation; it performs no research work.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, is_dataclass
from enum import Enum
from typing import Any


class ProvenanceClass(str, Enum):
    """How an artifact's content came to exist."""
    AI_ANALYSIS = "ai_analysis"
    DETERMINISTIC_EVIDENCE_BOUND = "deterministic_evidence_bound"


def canonical_bytes(value: Any) -> bytes:
    """Stable canonical encoding for identity derivation.

    Dataclasses are converted through ``asdict``; everything else through
    JSON with sorted keys.  Unserializable input raises rather than silently
    producing an identity that cannot be reproduced.
    """
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def content_fingerprint(value: Any) -> str:
    """Short content fingerprint; never an authenticity claim."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()[:16]


def _label(prefix: str, value: Any) -> str:
    return prefix + content_fingerprint(value)


def analysis_result_identity(result: Any) -> str:
    """Content identity for an AI AnalysisResult (no stable id field exists)."""
    return _label("ai-analysis-", result)


def evidence_insight_identity(insight: Any) -> str:
    """Content identity for an EvidenceInsight (no stable id field exists)."""
    return _label("evidence-insight-", insight)


def provenance_class_of(source_object: Any) -> ProvenanceClass:
    """Classify a source object by how its content was produced.

    Objects that carry their own evidence list were assembled by an AI analyst
    from retained evidence; they are proposals, not measurements.  Everything
    else reaching this helper is produced by a deterministic, rule-bound path.
    """
    evidence = getattr(source_object, "evidence", None)
    if isinstance(evidence, list):
        return ProvenanceClass.AI_ANALYSIS
    return ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND
