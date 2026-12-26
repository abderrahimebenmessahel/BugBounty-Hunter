"""HackerOne Ingestion Adapter - Orchestrates dual transports for HackerOne ingestion.

This adapter implements the BugcrowdTransport interface but internally uses
two separate transports (program + scope) to provide independent provenance
for program metadata and scope data.
"""

from __future__ import annotations

from typing import Iterator, List, Dict, Any, Optional
from datetime import datetime, UTC

from .transport import (
    BugcrowdTransport,
    PublicProgramsResponse,
    PaginationMetadata,
    SourceMetadata,
    TransportUnavailableError,
    AuthFailureError,
    RateLimitExceededError,
    MalformedResponseError,
    TransientTransportFailureError,
    RequestBudget,
)
from .hackerone_program_transport import HttpHackerOneProgramTransport
from .hackerone_scope_transport import HttpHackerOneScopeTransport
from .hackerone_scope_adapter import normalize_hackerone_scope_asset
from models.scope import SCOPE_SEMANTICS_WILDCARD_V2


class HackerOneIngestionAdapter(BugcrowdTransport):
    """
    Adapter that orchestrates HackerOne program and scope transports.
    
    This adapter implements the BugcrowdTransport interface, allowing it to be
    used directly by IngestionOrchestrator without any changes to the core.
    
    It yields PublicProgramsResponse objects that contain:
    - Program records with scope data merged in
    - provenance_token from the program transport (for program metadata)
    - scope_provenance_token from the scope transport (for scope data)
    
    This provides independent provenance tracking for both data sources.
    
    Supports dependency injection of pre-configured transports for testing
    and for shared RequestBudget enforcement across both transports.
    """

    def __init__(
        self,
        base_url: str,
        username: str,
        api_token: str,
        timeout: int = 30,
        per_page: int = 100,
        max_pages: Optional[int] = None,
        max_retries: int = 3,
        # Dependency injection for pre-configured transports (optional)
        program_transport: Optional[HttpHackerOneProgramTransport] = None,
        scope_transport: Optional[HttpHackerOneScopeTransport] = None,
    ) -> None:
        """
        Initialize the HackerOne adapter with dual transports.

        Args:
            base_url: Base URL for HackerOne API (e.g., "https://api.hackerone.com/v1")
            username: HackerOne username for HTTP Basic Auth
            api_token: HackerOne API token for HTTP Basic Auth
            timeout: Request timeout in seconds
            per_page: Items per page (1-100)
            max_pages: Maximum pages to fetch (None for all)
            max_retries: Maximum retry attempts for transient failures
            program_transport: Pre-configured program transport (DI, optional)
            scope_transport: Pre-configured scope transport (DI, optional)
        """
        if not base_url or not isinstance(base_url, str):
            raise ValueError("base_url must be a non-empty string")
        if not username or not isinstance(username, str):
            raise ValueError("username must be a non-empty string")
        if not api_token or not isinstance(api_token, str):
            raise ValueError("api_token must be a non-empty string")
        if not isinstance(timeout, int) or timeout <= 0:
            raise ValueError("timeout must be a positive integer")
        if not isinstance(per_page, int) or per_page < 1 or per_page > 100:
            raise ValueError("per_page must be an integer between 1 and 100")
        if max_pages is not None and (not isinstance(max_pages, int) or max_pages < 1):
            raise ValueError("max_pages must be a positive integer or None")
        if not isinstance(max_retries, int) or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")

        if program_transport is not None and not isinstance(program_transport, HttpHackerOneProgramTransport):
            raise ValueError("program_transport must be an HttpHackerOneProgramTransport instance or None")
        if scope_transport is not None and not isinstance(scope_transport, HttpHackerOneScopeTransport):
            raise ValueError("scope_transport must be an HttpHackerOneScopeTransport instance or None")

        # If DI transports provided, use them; otherwise create default transports
        if program_transport is not None:
            self._program_transport = program_transport
        else:
            # Program transport: base_url is the full programs endpoint
            program_base_url = base_url.rstrip('/')
            if not program_base_url.endswith('/hackers/programs'):
                program_base_url = f"{program_base_url}/hackers/programs"

            self._program_transport = HttpHackerOneProgramTransport(
                base_url=program_base_url,
                username=username,
                api_token=api_token,
                timeout=timeout,
                per_page=per_page,
                max_pages=max_pages,
                max_retries=max_retries,
            )

        if scope_transport is not None:
            self._scope_transport = scope_transport
        else:
            # Scope transport: base_url is the API root
            scope_base_url = base_url.rstrip('/')
            if scope_base_url.endswith('/hackers/programs'):
                scope_base_url = scope_base_url[:-len('/hackers/programs')]

            self._scope_transport = HttpHackerOneScopeTransport(
                base_url=scope_base_url,
                username=username,
                api_token=api_token,
                timeout=timeout,
                per_page=per_page,
                max_pages=max_pages,
                max_retries=max_retries,
            )

    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        """
        Fetch programs from HackerOne and merge scope data for each program.

        For each program fetched from the program transport:
        1. Extract the program handle
        2. Fetch structured scopes using the scope transport (semi-lazy: check budget first)
        3. Merge scope data into the program record
        4. Yield a PublicProgramsResponse with both provenance tokens

        Yields:
            PublicProgramsResponse: Combined program + scope data with dual provenance.

        Raises:
            TransportUnavailableError: If transport is unavailable.
            AuthFailureError: If authentication fails.
            RateLimitExceededError: If rate limited.
            MalformedResponseError: If response is malformed.
            TransientTransportFailureError: For transient failures.
        """
        for program_response in self._program_transport.fetch_public_programs():
            program_token = program_response.provenance_token
            source = program_response.source

            # For each program in this page, fetch its scope
            merged_records = []
            scope_tokens = []

            for program_record in program_response.records:
                handle = program_record.get('handle')
                
                if not handle:
                    # No handle - can't fetch scope, keep program as-is
                    merged_records.append(program_record)
                    scope_tokens.append(None)
                    continue

                # SEMI-LAZY SCOPE FETCH: Check budget before calling scope transport
                # If scope transport has a request budget and it's exhausted, skip scope fetch
                scope_data = []
                scope_token = None
                scope_budget_exhausted = False
                
                # Check if scope transport has a budget and if it's exhausted
                scope_budget = getattr(self._scope_transport, '_request_budget', None)
                if scope_budget is not None:
                    if not scope_budget.can_attempt():
                        scope_budget_exhausted = True
                        program_record['_scope_fetch_error'] = "Request budget exhausted before scope fetch"
                
                if not scope_budget_exhausted:
                    try:
                        for scope_response in self._scope_transport.fetch_scope_for_program(handle):
                            scope_data.extend(scope_response.records)
                            scope_token = scope_response.provenance_token
                            # Continue fetching all pages of scope data
                            # Note: For multiple pages, we keep the last scope_token as representative
                            # since all scope responses for a program share the same transport type
                    except (TransportUnavailableError, AuthFailureError, RateLimitExceededError,
                            MalformedResponseError, TransientTransportFailureError) as e:
                        # Scope fetch failed - record error in program but continue
                        program_record['_scope_fetch_error'] = str(e)
                        scope_token = None
                
                # Merge scope data into program record
                if scope_data:
                    # State how the published scope was READ.  HackerOne's
                    # structured scope records are typed (domain / wildcard
                    # / URL), and the wildcard grammar is what this platform
                    # implements at semantics version 2.  Leaving the
                    # version unstated stamped nothing into the record, and
                    # Scope then loaded as legacy v1 -- where a published
                    # wildcard such as *.booking.com matches as a literal
                    # and authorizes nothing.  The platform's own ingestion
                    # must not silently downgrade a published wildcard.
                    program_record = self._merge_scope_into_program(
                        program_record, scope_data,
                        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)
                
                merged_records.append(program_record)
                scope_tokens.append(scope_token)

            # Yield merged results with dual provenance
            # For simplicity, we yield one response per program page
            # with the scope tokens attached to individual records
            for i, record in enumerate(merged_records):
                # Create a response for this single program with its scope token
                yield PublicProgramsResponse(
                    records=[record],
                    pagination=PaginationMetadata(
                        page=program_response.pagination.page,
                        per_page=1,
                        total_pages=program_response.pagination.total_pages,
                        total_records=program_response.pagination.total_records,
                        has_next=(i == len(merged_records) - 1 and program_response.pagination.has_next),
                        has_prev=program_response.pagination.has_prev and i == 0,
                    ),
                    source=source,
                    provenance_token=program_token,
                    scope_provenance_token=scope_tokens[i],
                )

    def _merge_scope_into_program(
        self,
        program_record: Dict[str, Any],
        scope_records: List[Dict[str, Any]],
        *,
        semantics_version: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Merge HackerOne scope records into a program record.

        Converts HackerOne structured scope format to internal Scope model format.

        Args:
            program_record: The program record to add scope to.
            scope_records: List of flattened scope records from scope transport.

        Returns:
            Program record with scope field populated.
        """
        in_scope = []
        out_of_scope = []
        dropped_assets = []

        for scope_rec in scope_records:
            asset_identifier = scope_rec.get('asset_identifier')
            asset_type = scope_rec.get('asset_type')
            eligible_for_bounty = scope_rec.get('eligible_for_bounty', False)
            eligible_for_submission = scope_rec.get('eligible_for_submission', True)

            if not asset_identifier or not asset_type:
                continue

            try:
                asset_identifier, authoritative_value = normalize_hackerone_scope_asset(
                    asset_identifier, asset_type)
            except ValueError:
                # URL-shaped asset that cannot be reduced to a hostname without
                # broadening it (e.g. "https://*.example.com/").  Drop it from
                # the authorization surface and record it verbatim in the notes
                # so the declared scope is never silently widened.
                dropped_assets.append(scope_rec.get('asset_identifier'))
                continue

            asset = {
                "value": asset_identifier,
                "asset_type": asset_type,
                "description": scope_rec.get('instruction', ''),
            }
            if authoritative_value:
                asset["authoritative_value"] = authoritative_value

            # HackerOne doesn't have explicit in/out of scope in structured scopes
            # eligible_for_submission=True means in scope for testing
            # We'll put everything in in_scope for now, with bounty eligibility noted
            if eligible_for_submission:
                in_scope.append(asset)
            else:
                out_of_scope.append(asset)

        # Build scope dictionary matching internal Scope model
        program_id = program_record.get('program_id') or program_record.get('id') or ''
        handle = program_record.get('handle', '')

        notes = f"HackerOne program handle: {handle}"
        if dropped_assets:
            notes += ("; un-normalizable URL scope assets dropped (preserved verbatim, "
                      "never broadened): " + ", ".join(str(a) for a in dropped_assets if a))

        scope_dict = {
            "program_id": program_id,
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "allowed_types": list(set(s.get('asset_type') for s in scope_records if s.get('asset_type'))),
            "restrictions": [],
            "testing_limitations": [],
            "notes": notes,
            "source": "HackerOne",
            "last_validated": datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
        }
        if semantics_version is not None:
            if semantics_version != SCOPE_SEMANTICS_WILDCARD_V2:
                raise ValueError("unsupported HackerOne scope semantics version")
            scope_dict["semantics_version"] = semantics_version

        program_record['scope'] = scope_dict
        return program_record
