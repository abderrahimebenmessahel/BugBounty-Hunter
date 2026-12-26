"""Deterministic link-quality ordering for already-observed concrete links.

Phase 71.  This module is PURE ordering over URLs that were already
extracted from trusted bounded evidence by the existing observation
pipeline.  It never creates, mutates, normalizes-into, expands, or drops a
URL: every output entry is exactly one of the input entries, unchanged.

Ordering is about DISCOVERY VALUE (meaningful application/resource/
navigation surfaces vs. static presentation assets), never about
vulnerability likelihood.  The ranking is deterministic, stable, bounded,
and free of randomness, time, network, and AI judgment.

Security order of operations is unchanged: a high score never bypasses
scope, policy, authentication, budget, or the canonical execution path.
Rejection remains the exclusive province of the existing authorization
gates; ordering only decides WHICH already-eligible observation is
considered first within the existing discovery budget.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

__all__ = ["LinkQuality", "order_observed_links", "score_link"]


# Generic presentation/static asset FILE EXTENSIONS (application-independent).
_ASSET_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".bmp", ".tif", ".tiff", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".css", ".js", ".mjs", ".map", ".mp4", ".webm", ".mp3", ".wav",
})

# Structured representation extensions (feeds/structured documents).
_STRUCTURED_EXTENSIONS = frozenset({".json", ".xml", ".rss", ".atom"})

# Generic presentation-filename markers (icon/manifest/branding families).
_ASSET_NAME_MARKERS = (
    "favicon", "apple-touch-icon", "manifest", "sprite", "logo", "badge",
    "avatar", "icon",
)

# Generic web resource/navigation vocabulary (application-independent nouns).
_RESOURCE_SEGMENTS = frozenset({
    "api", "v1", "v2", "v3", "users", "user", "profile", "profiles",
    "projects", "project", "issues", "issue", "commits", "commit",
    "merge_requests", "pulls", "repositories", "repository", "repos",
    "groups", "orgs", "org", "search", "explore", "browse", "docs",
    "documentation", "blog", "posts", "post", "articles", "article",
    "news", "topics", "tags", "categories", "collections", "collection",
    "gems", "packages", "package", "plugins", "plugin", "trending",
    "popular", "latest", "feeds", "feed", "dashboard", "account",
    "settings", "versions", "version", "releases", "release", "source",
    "tree", "blob", "resources", "resource", "items", "item", "pages",
    "page", "catalog", "categories", "marketplace",
})

_MAX_RESOURCE_BONUS = 32


@dataclass(frozen=True)
class LinkQuality:
    """One ordered observation.  ``url`` is EXACTLY the input string."""
    url: str
    score: int
    reasons: tuple = field(default_factory=tuple)


def _path_segments(path: str) -> list:
    return [s for s in path.split("/") if s]


def _last_segment_extension(path: str) -> str:
    segments = _path_segments(path)
    if not segments:
        return ""
    last = segments[-1].lower()
    if "." not in last:
        return ""
    return "." + last.rsplit(".", 1)[1]


def score_link(url: str) -> LinkQuality:
    """Score one already-observed concrete URL deterministically.

    The URL is parsed read-only; the returned ``url`` is the identical
    input string.
    """
    reasons: list = []
    if not isinstance(url, str) or not url:
        return LinkQuality(url=url if isinstance(url, str) else "",
                           score=0, reasons=("non_string",))
    try:
        parts = urlsplit(url)
    except ValueError:
        return LinkQuality(url=url, score=0, reasons=("unparseable",))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return LinkQuality(url=url, score=0, reasons=("non_http",))

    score = 0
    segments = _path_segments(parts.path)
    lowered = [s.lower() for s in segments]
    ext = _last_segment_extension(parts.path)

    if ext in _ASSET_EXTENSIONS:
        score -= 100
        reasons.append("static_asset_extension")
    elif ext in _STRUCTURED_EXTENSIONS:
        score += 6
        reasons.append("structured_representation")

    last = lowered[-1] if lowered else ""
    if any(marker in last for marker in _ASSET_NAME_MARKERS):
        score -= 80
        reasons.append("presentation_marker")

    resource_hits = sorted({s for s in lowered if s in _RESOURCE_SEGMENTS})
    if resource_hits:
        bonus = min(8 * len(resource_hits), _MAX_RESOURCE_BONUS)
        score += bonus
        reasons.append("resource_segments:" + ",".join(resource_hits))

    depth_bonus = 2 * min(len(segments), 4)
    if depth_bonus:
        score += depth_bonus
        reasons.append(f"depth:{len(segments)}")

    if parts.query:
        score += 8
        reasons.append("parameter_surface")

    if parts.path in ("", "/"):
        score -= 10
        reasons.append("root_self")

    return LinkQuality(url=url, score=score, reasons=tuple(reasons))


def order_observed_links(urls, *, seed_url: str | None = None) -> list:
    """Deterministically order already-observed concrete URLs.

    - exact duplicates are collapsed to their FIRST occurrence (dedup only;
      no URL is altered);
    - ordering key: quality score descending, then the exact URL string
      ascending (stable, reproducible tie-break);
    - ``seed_url`` (optional) marks a self-reference for de-prioritization
      but never removes or alters any entry.
    """
    seen = set()
    unique = []
    for u in urls:
        if not isinstance(u, str) or u in seen:
            continue
        seen.add(u)
        unique.append(u)

    scored = [score_link(u) for u in unique]
    if seed_url is not None:
        rescored = []
        for entry in scored:
            if entry.url == seed_url:
                reasons = entry.reasons + ("seed_self",)
                entry = LinkQuality(url=entry.url,
                                    score=entry.score - 5,
                                    reasons=reasons)
            rescored.append(entry)
        scored = rescored
    scored.sort(key=lambda e: (-e.score, e.url))
    return scored
