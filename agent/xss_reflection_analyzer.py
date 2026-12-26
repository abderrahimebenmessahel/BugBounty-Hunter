"""XSS Reflection Analysis for BugBounty-Hunter V6.5 Phase 3.

Deterministic, static analysis of HTTP response bodies to classify
reflection context of a known test marker. No JavaScript execution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal, Optional


@dataclass(frozen=True)
class ReflectionObservation:
    """Immutable observation of marker reflection in HTTP response.
    
    Pure static analysis - no code execution, no browser simulation.
    """
    reflected: bool
    context: Literal["no_reflection", "html_text", "html_attribute", "script_context", "unknown"]
    encoding: Literal["none", "html_entity", "url", "javascript", "unknown"]
    marker: str
    evidence_offset: int
    confidence: float
    context_evidence: str  # Surrounding text for provenance


def analyze_reflection(
    body: str,
    marker: str,
    max_context_chars: int = 100,
) -> ReflectionObservation:
    """Analyze response body for marker reflection and classify context.
    
    Args:
        body: HTTP response body text (can be truncated preview)
        marker: The deterministic test marker to search for
        max_context_chars: Characters of context to capture around marker
        
    Returns:
        ReflectionObservation with deterministic classification
    """
    if not body or not marker:
        return ReflectionObservation(
            reflected=False,
            context="no_reflection",
            encoding="unknown",
            marker=marker,
            evidence_offset=-1,
            confidence=1.0,
            context_evidence="",
        )
    
    # Find all occurrences of marker
    positions = []
    start = 0
    while True:
        idx = body.find(marker, start)
        if idx == -1:
            break
        positions.append(idx)
        start = idx + 1
    
    if not positions:
        return ReflectionObservation(
            reflected=False,
            context="no_reflection",
            encoding="unknown",
            marker=marker,
            evidence_offset=-1,
            confidence=1.0,
            context_evidence="",
        )
    
    # Use first occurrence for classification
    offset = positions[0]
    context_start = max(0, offset - max_context_chars)
    context_end = min(len(body), offset + len(marker) + max_context_chars)
    context_text = body[context_start:context_end]
    
    # Determine encoding by checking characters immediately around marker
    encoding = _detect_encoding(body, offset, len(marker))
    
    # Determine context by analyzing surrounding HTML structure
    context = _classify_context(body, offset, len(marker))
    
    # Confidence based on context clarity
    confidence = _calculate_confidence(context, encoding, context_text)
    
    return ReflectionObservation(
        reflected=True,
        context=context,
        encoding=encoding,
        marker=marker,
        evidence_offset=offset,
        confidence=confidence,
        context_evidence=context_text,
    )


def _detect_encoding(
    body: str,
    offset: int,
    marker_len: int,
) -> Literal["none", "html_entity", "url", "javascript", "unknown"]:
    """Detect encoding of marker in response."""
    # Check for HTML entity encoding (e.g., < > " ')
    # Look at characters before and after marker
    before = body[max(0, offset - 20):offset]
    after = body[offset + marker_len:offset + marker_len + 20]
    
    # HTML entity encoding - check the actual text at the marker position
    marker_text = body[offset:offset + marker_len]
    if re.search(r'&(?:lt|gt|quot|#x27|#39|amp);', marker_text):
        return "html_entity"
    # Check if marker appears with HTML entities around it
    surrounding = before + after
    if re.search(r'&(?:lt|gt|quot|#x27|#39|amp);', surrounding):
        return "html_entity"
    
    # URL encoding - %XX patterns
    if re.search(r'%[0-9A-Fa-f]{2}', surrounding):
        return "url"
    
    # JavaScript encoding - \xXX \uXXXX patterns
    if re.search(r'\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}', surrounding):
        return "javascript"
    
    return "none"


def _classify_context(
    body: str,
    offset: int,
    marker_len: int,
) -> Literal["html_text", "html_attribute", "script_context", "unknown"]:
    """Classify the HTML/JS context where marker appears."""
    # Get reasonable window around marker for context analysis
    window_start = max(0, offset - 500)
    window_end = min(len(body), offset + marker_len + 500)
    window = body[window_start:window_end]
    marker_in_window = offset - window_start
    
    # Check if inside <script>...</script>
    if _is_inside_script_tag(window, marker_in_window, marker_len):
        return "script_context"
    
    # Check if inside HTML attribute (between quotes after =)
    if _is_inside_attribute(window, marker_in_window, marker_len):
        return "html_attribute"
    
    # Check if between HTML tags (text content)
    if _is_in_html_text(window, marker_in_window, marker_len):
        return "html_text"
    
    return "unknown"


def _is_inside_script_tag(
    window: str,
    marker_pos: int,
    marker_len: int,
) -> bool:
    """Check if marker is inside a <script> block."""
    # Find all script tags in window
    script_pattern = re.compile(r'<script\b[^>]*>(.*?)</script>', re.IGNORECASE | re.DOTALL)
    for match in script_pattern.finditer(window):
        script_start = match.start(1)  # Content start
        script_end = match.end(1)      # Content end
        if script_start <= marker_pos < script_end:
            return True
        # Also check if marker overlaps with script tag boundaries
        if marker_pos < script_end and marker_pos + marker_len > script_start:
            return True
    return False


def _is_inside_attribute(
    window: str,
    marker_pos: int,
    marker_len: int,
) -> bool:
    """Check if marker is inside an HTML attribute value."""
    # Look backwards from marker for attribute pattern: attr="value"
    # We need to find an unclosed quote before the marker
    before = window[:marker_pos]
    
    # Find the last quote before marker
    last_double_quote = before.rfind('"')
    last_single_quote = before.rfind("'")
    
    # Determine which quote is the attribute delimiter
    if last_double_quote > last_single_quote:
        quote_char = '"'
        quote_pos = last_double_quote
    elif last_single_quote > last_double_quote:
        quote_char = "'"
        quote_pos = last_single_quote
    else:
        return False
    
    # Check if this quote is part of an attribute (preceded by =)
    attr_check = before[max(0, quote_pos - 20):quote_pos]
    if not re.search(r'=\s*$', attr_check):
        return False
    
    # Check if attribute is closed after marker
    after = window[marker_pos + marker_len:]
    if quote_char in after:
        return True
    
    return False


def _is_in_html_text(
    window: str,
    marker_pos: int,
    marker_len: int,
) -> bool:
    """Check if marker is in HTML text content (between tags)."""
    # Simple heuristic: if not in script or attribute, and surrounded by tags or text
    # Look for tag boundaries around marker
    before = window[:marker_pos]
    after = window[marker_pos + marker_len:]
    
    # Check if there's a closing tag before and opening tag after (text between tags)
    last_gt_before = before.rfind('>')
    first_lt_after = after.find('<')
    
    # If we're between > and < (text node), likely html_text
    if last_gt_before != -1 and first_lt_after != -1:
        # Verify it's not inside an unclosed tag
        # Check if the last tag before is self-closing or properly closed
        tag_before = before[last_gt_before - 50:last_gt_before] if last_gt_before >= 50 else before[:last_gt_before]
        # Look for an opening tag that hasn't been closed
        # If the last > belongs to a closing tag (</...>), it's text
        # If it's an opening tag (<tag>) and no closing tag found, it might be unclosed
        # Better: check if we're immediately after a > that belongs to an opening tag
        # and before a < that belongs to a closing tag
        # For now, simpler check: if we're between > and <, it's likely text content
        return True
    
    return False


def _calculate_confidence(
    context: str,
    encoding: str,
    context_text: str,
) -> float:
    """Calculate confidence score for the observation."""
    base = 0.7
    
    if context == "html_text":
        base = 0.85
    elif context == "html_attribute":
        base = 0.9
    elif context == "script_context":
        base = 0.95
    elif context == "unknown":
        base = 0.5
    
    # Adjust for encoding
    if encoding == "none":
        base += 0.05
    elif encoding in ["html_entity", "url", "javascript"]:
        base -= 0.1  # Encoded = less clear
    
    # Adjust for context clarity
    if len(context_text) < 50:
        base -= 0.1
    
    return max(0.1, min(1.0, base))


def format_reflection_evidence(obs: ReflectionObservation) -> str:
    """Format reflection observation for evidence_collected.
    
    Format matches the parser in vulnerability_assessment.py:
    ReflectionObservation: reflected=<true|false> encoding=<type> context=<type> snippet=<text>
    """
    if not obs.reflected:
        return f"ReflectionObservation: reflected=false encoding=unknown context=no_reflection snippet=marker_not_found marker={obs.marker}"
    
    return (
        f"ReflectionObservation: reflected=true "
        f"encoding={obs.encoding} "
        f"context={obs.context} "
        f"snippet={obs.context_evidence[:200]} "
        f"marker={obs.marker} "
        f"offset={obs.evidence_offset} "
        f"confidence={obs.confidence:.2f}"
    )