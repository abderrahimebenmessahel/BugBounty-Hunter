"""Evidence-driven input correlation.

Derives justified follow-up test inputs from the campaign's own retained
observed-link evidence -- never from invention.  The retained observed-link
sets are the live executions' response evidence: the URLs the application
itself passed in its responses.  A URL that carries a query parameter name
names both a path the application uses and a key it parses; that pair is
the only justified input for an evidence-parameter observation on the
asset.

Everything here is deterministic and offline: no request is issued, no
value is invented.  A path with no query string (a stylesheet, an icon, a
manifest) names no parameter and justifies nothing.
"""

import dataclasses
import html
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence
from urllib.parse import unquote, urlsplit

__all__ = ["CorrelatedInput", "correlate_evidence_inputs"]

#: Path extensions whose responses are static assets.  A duplicate-key
#: observation on a stylesheet, script or image observes nothing about
#: application parameter binding, so such paths justify nothing.
_STATIC_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map", ".json", ".xml", ".txt", ".png",
    ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".webm", ".pdf", ".zip", ".rss",
})


def _is_static_path(path: str) -> bool:
    last = path.rsplit("/", 1)[-1].lower()
    return any(last.endswith(ext) for ext in _STATIC_EXTENSIONS)
#: A parameter name an application could actually carry: HTML form and query
#: parameter names are ASCII identifiers, optionally with ``.``, ``-``, ``_``
#: and ``[]`` (framework bracket syntax such as ``filter[name]``).  Anything
#: containing whitespace, punctuation from source code, or a URL/query
#: fragment is a mis-extraction, not a parameter.
_PARAMETER_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}$")

#: The maximum bracket pairs, so ``]a[b[c[`` -- a JavaScript array index, not
#: a parameter -- is refused rather than accepted as a malformed bracket form.
_MAX_BRACKETS = 2


def _is_well_formed_parameter_name(name: str, *, discovery_source: str = ""
                                    ) -> bool:
    """Could an application actually carry this as a parameter name?

    The live Booking.com campaign's correlation produced
    ``t.eventProcessor.apply(t,e):t.queue.push(e) }`` and
    ``n.parentNode:r.body).insertBefore(t,n)}`` as candidate parameters: the
    body extractor reads JavaScript constants as well as real inputs, and
    without this filter every fragment of minified source became a candidate.
    The same filter is what makes a URL-consuming parameter trustworthy: it
    must be a parameter the application declares, not a string that merely
    appeared near one.

    * **Provenance.** Shape alone cannot tell ``search`` from
      ``t.initiatorVersion`` -- both are identifier-shaped -- so the
      extractor that named the parameter decides.  Only ``html_link`` and
      ``http_body`` name an input the application SENDS; ``javascript_static``
      names a local variable, and a follow-up built on one would test the
      campaign's own extractor rather than the application.
    """
    candidate = str(name or "").strip()
    if not candidate or len(candidate) > 64:
        return False
    if not _PARAMETER_NAME_RE.match(candidate):
        return False
    # Reject a name that is really a URL or a query fragment: ``?x=1`` and
    # ``https://...`` come from mis-parsed href values, not declarations.
    if "?" in candidate or "=" in candidate or "://" in candidate:
        return False
    if candidate.count("[") != candidate.count("]"):
        return False
    if (candidate.count("[") + candidate.count("]")) > _MAX_BRACKETS * 2:
        return False
    source = str(discovery_source or "").strip()
    if source and source not in _DECLARING_SOURCES:
        return False
    return True


#: The discovery sources that name an input the application SENDS: a link's
#: query string and an HTTP body's keys.  A JavaScript constant is a name the
#: application keeps to itself, so it is a local variable rather than a
#: parameter.
_DECLARING_SOURCES = frozenset({"html_link", "http_body", "html_form"})



@dataclasses.dataclass(frozen=True)
class CorrelatedInput:
    """One evidence-named (path, query key) pair with its provenance."""

    asset: str
    query_key: str
    target_path: str
    observed_url: str
    observation_id: str
    source_set_digest: str
    link_kind: str

    def to_dict(self) -> Dict[str, Any]:
        return {"asset": self.asset, "query_key": self.query_key,
                "target_path": self.target_path,
                "observed_url": self.observed_url,
                "observation_id": self.observation_id,
                "source_set_digest": self.source_set_digest,
                "link_kind": self.link_kind}


def _url_valued_keys(query: str, allowed_hosts: Sequence[str] = ()) -> List[tuple]:
    """The parameters whose raw values parse as absolute http(s) URLs.

    These are the server-side-fetch surface: an application that passes a
    client-supplied URL to a server-side fetch turns the parameter into an
    SSRF vector.  The retained observed links are the campaign's own
    evidence, so a URL-valued parameter is evidence-named, never invented.
    Returns ``(key, observed_value)`` pairs in query order.
    """
    out: List[tuple] = []
    for part in query.split("&"):
        if "=" not in part:
            continue
        name, _, value = part.partition("=")
        name = name.strip()
        if not name:
            continue
        cleaned = unquote(value.strip())
        try:
            parts = urlsplit(cleaned)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.hostname:
            from agent.campaign_preparation import _validate_fetch_destination
            try:
                _validate_fetch_destination(
                    cleaned, allowed_hosts=allowed_hosts)
            except Exception:
                continue
            out.append((unquote(name), cleaned[:2083]))
    return out


def _query_keys(query: str) -> List[str]:
    """The parameter names a raw query string carries, in order, deduplicated."""
    keys: List[str] = []
    for part in query.split("&"):
        name = part.split("=", 1)[0].strip()
        if name and name not in keys:
            keys.append(unquote(name))
    return keys


def _candidates_from_set(set_path: Path, program_id: str,
                         assets: Sequence[str]) -> List[CorrelatedInput]:
    try:
        record = json.loads(set_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if str(record.get("program_id", "")) != program_id:
        return []
    digest = str(record.get("source_result_digest", "")
                 or set_path.stem)
    out: List[CorrelatedInput] = []
    for observation in record.get("observations") or ():
        url = str(observation.get("observed_url", ""))
        # The evidence is raw HTML attribute text: an href often carries
        # HTML-entity-encoded separators (&amp;).  Decode before parsing,
        # or the "key" is the mangled fragment ("amp;include").
        parts = urlsplit(html.unescape(url))
        if parts.scheme not in ("http", "https"):
            continue
        host = parts.hostname or ""
        if host not in assets:
            continue
        keys = _query_keys(parts.query)
        if not keys:
            # A queryless URL (stylesheet, icon, manifest) names no
            # parameter: it justifies no duplicate-key observation.
            continue
        path = parts.path or "/"
        if _is_static_path(path):
            # A static asset's query is a cache-buster or a build hint,
            # not an application parameter.
            continue
        # A key from a link's own query string is declared by the
        # application, so the shape test applies without a source filter.
        for key in keys:
            if not _is_well_formed_parameter_name(key):
                continue
            out.append(CorrelatedInput(
                asset=host, query_key=key, target_path=path,
                observed_url=url,
                observation_id=str(observation.get("observation_id", "")),
                source_set_digest=digest,
                link_kind=str(observation.get("link_kind", ""))))
    return out


def _discovery_candidates(studio: Path, program_id: str,
                          assets: Sequence[str]
                          ) -> List[CorrelatedInput]:
    """Candidates from the retained body-parameter discovery records.

    The execution path's deterministic extractors name the parameters
    the application itself passes in its own HTML, JavaScript and JSON
    bodies.  A query-located parameter on a non-static path of an
    in-scope asset is a justified duplicate-key candidate, with the
    discovery record's digest as provenance.
    """
    asset_set = {str(a) for a in assets}
    out: List[CorrelatedInput] = []
    for record_file in sorted(studio.glob(
            "*/discovered_parameters/*.json")):
        try:
            record = json.loads(record_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if str(record.get("program_id", "")) != program_id:
            continue
        source_url = str(record.get("target_url", ""))
        parts = urlsplit(html.unescape(source_url))
        if parts.scheme not in ("http", "https"):
            continue
        host = parts.hostname or ""
        if host not in asset_set:
            continue
        for parameter in record.get("parameters") or ():
            if str(parameter.get("location", "")) != "query":
                continue
            name = str(parameter.get("name", "")).strip()
            path = parts.path or "/"
            if not _is_well_formed_parameter_name(
                    name,
                    discovery_source=str(parameter.get(
                        "discovery_source", ""))):
                continue
            if _is_static_path(path):
                continue
            out.append(CorrelatedInput(
                asset=host, query_key=unquote(name)[:128],
                target_path=path, observed_url=source_url[:512],
                observation_id=str(parameter.get(
                    "source_evidence_id", ""))[:128],
                source_set_digest=record_file.stem,
                link_kind="body_parameter:%s" % str(
                    parameter.get("extractor", ""))[:40]))
    return out


def url_surface_candidates(*, data_dir: Path, program_id: str,
                            assets: Sequence[str],
                            allowed_hosts: Sequence[str] = ()
                            ) -> Dict[str, List[Dict[str, Any]]]:
    """The evidence-named URL-valued parameters, per in-scope asset.

    The SSRF surface read straight from the retained evidence: every
    observed-link URL whose query carries a parameter whose value is an
    absolute http(s) URL.  Path, key and observed value are all recorded
    with the provenance of the observation that named them.

    An EMPTY result is an honest negative, not a failure to look: it means
    the retained evidence names no URL-valued parameter, so the campaign has
    no justified server-side-fetch input.  Before the 2026-11-11 shape and
    provenance filters, the empty result was ambiguous -- it could equally
    mean "nothing to find" or "everything was filtered out as junk" -- and
    the live Nextcloud campaign's parked ``fetch_input`` question was raised
    without being able to distinguish the two.  Neither is fabricated: no
    URL, parameter or value is invented here, and the operator's question
    stays parked until the evidence names a real one.
    """
    studio = Path(data_dir) / "campaign_studio"
    if not studio.is_dir():
        return {}
    asset_set = {str(a) for a in assets}
    found: Dict[str, Dict[tuple, Dict[str, Any]]] = {}
    for set_file in sorted(studio.glob("*/observed_links/*.json")):
        try:
            record = json.loads(set_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if str(record.get("program_id", "")) != program_id:
            continue
        digest = str(record.get("source_result_digest", "") or
                     set_file.stem)
        for observation in record.get("observations") or []:
            url = str(observation.get("observed_url", ""))
            parts = urlsplit(html.unescape(url))
            if parts.scheme not in ("http", "https"):
                continue
            host = parts.hostname or ""
            if host not in asset_set:
                continue
            path = parts.path or "/"
            if _is_static_path(path):
                continue
            for key, value in _url_valued_keys(
                    parts.query, allowed_hosts=allowed_hosts):
                entry = {
                    "asset": host, "url_key": key, "url_value": value,
                    "target_path": path,
                    "observed_url": url[:2083],
                    "observation_id": str(observation.get(
                        "observation_id", ""))[:128],
                    "source_set_digest": digest,
                    "link_kind": str(observation.get("link_kind", "")),
                }
                found.setdefault(host, {}).setdefault(
                    (path, key, digest), entry)
    return {asset: [latest[k] for k in sorted(latest)]
            for asset, latest in found.items()}


def correlate_evidence_inputs(*, data_dir: Path, program_id: str,
                              assets: Sequence[str]
                              ) -> Dict[str, List[CorrelatedInput]]:
    """Scan the campaign studio's retained evidence and return, per
    asset, the justified (path, query key) candidates.

    Two evidence sources feed the same rules: the observed-link sets
    (the URLs the application passed in its responses) and the retained
    body-parameter discovery records (the parameters the application's
    own HTML, JavaScript and JSON name).  Deterministic: the studio
    directories are scanned in sorted order and each asset's candidates
    are sorted by (path, key, observation id), so the same evidence
    always yields the same derivation.
    """
    studio = Path(data_dir) / "campaign_studio"
    if not studio.is_dir():
        return {}
    asset_set = {str(a) for a in assets}
    found: Dict[str, Dict[tuple, CorrelatedInput]] = {}
    sources = [studio.glob("*/observed_links/*.json")]
    for set_file in sorted(sources[0]):
        for candidate in _candidates_from_set(set_file, program_id,
                                              asset_set):
            key = (candidate.target_path, candidate.query_key,
                   candidate.observation_id)
            per_asset = found.setdefault(candidate.asset, {})
            per_asset.setdefault(key, candidate)
    for candidate in _discovery_candidates(studio, program_id, asset_set):
        key = (candidate.target_path, candidate.query_key,
               candidate.observation_id)
        per_asset = found.setdefault(candidate.asset, {})
        per_asset.setdefault(key, candidate)
    out: Dict[str, List[CorrelatedInput]] = {}
    for asset, per_asset in found.items():
        out[asset] = [per_asset[k] for k in sorted(per_asset)]
    return out
