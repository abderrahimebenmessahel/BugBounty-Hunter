"""HackerOne Program Transport - Production HTTP transport for HackerOne program discovery.

This transport fetches program metadata from HackerOne API.
Registered as EXECUTION_AUTHORIZED in TrustedTransportRegistry.
"""

from __future__ import annotations

import base64
import time
from typing import Iterator, Optional, List, Dict, Any
from datetime import datetime, UTC

import requests
from requests.exceptions import RequestException, Timeout, ConnectionError

from .transport import (
    BugcrowdTransport,
    TransportUnavailableError,
    MalformedResponseError,
    RateLimitExceededError,
    AuthFailureError,
    TransientTransportFailureError,
    PublicProgramsResponse,
    PaginationMetadata,
    SourceMetadata,
    PROVENANCE_TOKEN_FACTORY,
    RequestBudget,
)


class HttpHackerOneProgramTransport(BugcrowdTransport):
    """
    HTTP implementation of BugcrowdTransport for fetching HackerOne program records.

    This transport makes actual HTTP requests to the HackerOne API, but is designed
    to be tested with mocked HTTP responses.

    Configuration:
        base_url (str): Base URL for the HackerOne programs endpoint 
                       (e.g., "https://api.hackerone.com/v1/hackers/programs").
        username (str): HackerOne username for HTTP Basic Auth.
        api_token (str): HackerOne API token for HTTP Basic Auth.
        timeout (int): Request timeout in seconds (default: 30).
        per_page (int): Number of programs to fetch per page (default: 100, max: 100).
        max_pages (Optional[int]): Maximum number of pages to fetch (None for all).
        max_retries (int): Maximum number of retry attempts for transient failures (default: 3).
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
        request_budget: Optional['RequestBudget'] = None,
    ) -> None:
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
        if request_budget is not None and not isinstance(request_budget, RequestBudget):
            raise ValueError("request_budget must be a RequestBudget instance or None")

        self.base_url = base_url.rstrip('/')
        self.username = username
        self.api_token = api_token
        self.timeout = timeout
        self.per_page = per_page
        self.max_pages = max_pages
        self.max_retries = max_retries
        self._request_budget = request_budget

    def _build_auth_header(self) -> str:
        """Build HTTP Basic Auth header from username and API token."""
        credentials = f"{self.username}:{self.api_token}"
        encoded = base64.b64encode(credentials.encode()).decode()
        return f"Basic {encoded}"

    def _make_request(self, session: requests.Session, url: str, params: Dict[str, Any]) -> requests.Response:
        """
        Make a SINGLE HTTP GET request.
        
        This method performs exactly ONE HTTP call. Retries and budget enforcement 
        are handled by the caller (fetch_public_programs).
        
        Args:
            session: Requests session to use
            url: URL to request
            params: Query parameters
            
        Returns:
            Response object
            
        Raises:
            TransportUnavailableError: If transport fails
            TransientTransportFailureError: For transient failures (timeout, connection error)
        """
        try:
            response = session.get(
                url,
                params=params,
                timeout=self.timeout,
            )
            return response
        except (Timeout, ConnectionError) as e:
            raise TransientTransportFailureError(str(e))
        except RequestException as e:
            raise TransportUnavailableError(str(e))

    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        """
        Fetch public program records from HackerOne API.

        Yields:
            PublicProgramsResponse: Each response contains a batch of records, 
                                    pagination, and source metadata with provenance token.

        Raises:
            TransportUnavailableError: If the transport is unavailable or budget exhausted.
            MalformedResponseError: If the response is malformed.
            RateLimitExceededError: If the rate limit is exceeded.
            AuthFailureError: If authentication or authorization fails.
            TransientTransportFailureError: For transient failures.
        """
        session = requests.Session()
        headers = {
            'Accept': 'application/json',
            'Authorization': self._build_auth_header(),
        }
        session.headers.update(headers)

        page_number = 1
        pages_fetched = 0

        while True:
            if self.max_pages is not None and pages_fetched >= self.max_pages:
                break

            # Check budget BEFORE each page request (for pagination)
            if self._request_budget is not None:
                if not self._request_budget.can_attempt():
                    # Budget exhausted during pagination - stop cleanly if we've yielded pages,
                    # otherwise raise (no pages could be fetched at all)
                    if pages_fetched > 0:
                        break
                    else:
                        raise TransportUnavailableError("Request budget exhausted")

            params = {
                'page[number]': page_number,
                'page[size]': min(self.per_page, 100),
            }

            last_exception = None
            for attempt in range(self.max_retries + 1):
                # Check budget BEFORE each HTTP attempt (counts retries)
                if self._request_budget is not None:
                    if not self._request_budget.record_attempt():
                        raise TransportUnavailableError("Request budget exhausted")
                
                try:
                    response = self._make_request(session, self.base_url, params)
                    break  # Success - exit retry loop
                except TransientTransportFailureError as e:
                    last_exception = e
                except TransportUnavailableError as e:
                    last_exception = e

                if attempt == self.max_retries:
                    if last_exception:
                        raise last_exception
                    raise TransportUnavailableError("Unknown error after retries")

                time.sleep(2 ** attempt)

            if response.status_code == 401 or response.status_code == 403:
                raise AuthFailureError(
                    f"Authentication failed: {response.status_code} {response.reason}"
                )
            if response.status_code == 429:
                raise RateLimitExceededError(
                    f"Rate limit exceeded: {response.status_code} {response.reason}"
                )
            if response.status_code >= 500:
                raise TransportUnavailableError(
                    f"Server error: {response.status_code} {response.reason}"
                )
            if response.status_code != 200:
                raise MalformedResponseError(
                    f"Unexpected status code: {response.status_code} {response.reason}"
                )

            try:
                data = response.json()
            except ValueError as e:
                raise MalformedResponseError(f"Invalid JSON response: {e}")

            if not isinstance(data, dict):
                raise MalformedResponseError("Response is not a JSON object")
            if 'data' not in data or not isinstance(data['data'], list):
                raise MalformedResponseError("Missing or invalid 'data' field in response")
            if 'links' not in data or not isinstance(data['links'], dict):
                raise MalformedResponseError("Missing or invalid 'links' field in response")

            page_number = page_number
            has_next = bool(data['links'].get('next'))
            has_prev = page_number > 1

            pagination = PaginationMetadata(
                page=page_number,
                per_page=self.per_page,
                total_pages=None,
                total_records=None,
                has_next=has_next,
                has_prev=has_prev,
            )

            source = SourceMetadata(
                source="HackerOne",
                fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                request_id=response.headers.get('X-Request-ID'),
            )

            # Create provenance token for this response
            provenance_token = PROVENANCE_TOKEN_FACTORY.create(
                transport_type=self.__class__.__name__,
                request_id=source.request_id,
            )

            # Flatten the HackerOne program resources
            flattened_records = [
                self._flatten_program_resource(resource)
                for resource in data['data']
            ]

            yield PublicProgramsResponse(
                records=flattened_records,
                pagination=pagination,
                source=source,
                provenance_token=provenance_token,
            )

            pages_fetched += 1
            page_number += 1

            if not has_next:
                break

    def _flatten_program_resource(self, resource: Dict[str, Any]) -> Dict[str, Any]:
        """
        Flatten a HackerOne program resource into a flat dictionary.

        Args:
            resource: A HackerOne program resource object.

        Returns:
            A flattened dictionary with the expected keys for Program model.
        """
        attributes = resource.get('attributes', {})

        # HackerOne exposes the program lifecycle in two attributes: `state`
        # (public_mode for every public program) and `submission_state`, which
        # is the real liveness signal (open / paused).  Mapping on `state`
        # alone collapses all public programs to UNKNOWN and hides whether a
        # program is actually accepting submissions.
        state_mapping = {
            'open': 'active',
            'active': 'active',
            'paused': 'paused',
            'closed': 'closed',
            'draft': 'unknown',
        }
        submission_state = attributes.get('submission_state')
        state = attributes.get('state', 'unknown')
        program_status = state_mapping.get(submission_state or state, 'unknown')

        flattened = {
            "program_id": resource.get('id'),
            "handle": attributes.get('handle'),  # HackerOne-specific: handle for scope endpoint
            "name": attributes.get('name'),
            "platform": "hackerone",
            "status": program_status,
            "url": attributes.get('url'),
            "reward": {
                "has_bounty": attributes.get('offers_bounties', False),
                "currency": attributes.get('currency', 'USD'),
                "min_reward": attributes.get('minimum_bounty'),
                "max_reward": attributes.get('maximum_bounty'),
            },
            # HackerOne exposes the authoritative rules document in `policy`
            # (markdown) and never returns a separate `description`, so the
            # policy is what the operator must be able to review post-ingest.
            "notes": attributes.get('description', '') or attributes.get('policy', ''),
            "scope": None,  # Will be populated by scope transport
            "restrictions": [],
            "structured_scopes_url": attributes.get('structured_scopes_url'),
            "scope_exclusions_url": attributes.get('scope_exclusions_url'),
        }
        return flattened