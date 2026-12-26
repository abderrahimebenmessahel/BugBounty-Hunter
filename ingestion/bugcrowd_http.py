from __future__ import annotations

import time

from .transport import RequestBudget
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
)
from models.program import Platform, ProgramStatus


class HttpBugcrowdTransport(BugcrowdTransport):
    """
    HTTP implementation of BugcrowdTransport for fetching public program records.

    This transport makes actual HTTP requests to the Bugcrowd API (JSON:API format), but is designed
    to be tested with mocked HTTP responses.

    Configuration:
        base_url (str): Base URL for the Bugcrowd public programs endpoint (e.g., "https://api.bugcrowd.com/programs").
        auth_token (str): Bugcrowd API token for authentication in the format "USERNAME:TOKEN".
        timeout (int): Request timeout in seconds (default: 30).
        per_page (int): Number of programs to fetch per page (default: 100, max: 100).
        max_pages (Optional[int]): Maximum number of pages to fetch (None for all).
        max_retries (int): Maximum number of retry attempts for transient failures (default: 3).
    """

    def __init__(
        self,
        base_url: str,
        auth_token: Optional[str] = None,
        timeout: int = 30,
        per_page: int = 100,
        max_pages: Optional[int] = None,
        max_retries: int = 3,
        request_budget: Optional[RequestBudget] = None,
    ) -> None:
        if not base_url or not isinstance(base_url, str):
            raise ValueError("base_url must be a non-empty string")
        if auth_token is not None and not isinstance(auth_token, str):
            raise ValueError("auth_token must be a string or None")
        if not isinstance(timeout, int) or timeout <= 0:
            raise ValueError("timeout must be a positive integer")
        if not isinstance(per_page, int) or per_page < 1 or per_page > 100:
            raise ValueError("per_page must be an integer between 1 and 100")
        if max_pages is not None and (not isinstance(max_pages, int) or max_pages < 1):
            raise ValueError("max_pages must be a positive integer or None")
        if not isinstance(max_retries, int) or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")

        self.base_url = base_url.rstrip('/')
        self.auth_token = auth_token
        self.timeout = timeout
        self.per_page = per_page
        self.max_pages = max_pages
        self.max_retries = max_retries
        self._request_budget = request_budget

    def _flatten_program_resource(self, resource: Dict[str, Any]) -> Dict[str, Any]:
        """
        Flatten a JSON:API program resource into a flat dictionary expected by the tests.

        Args:
            resource: A JSON:API resource object representing a program.

        Returns:
            A flattened dictionary with the expected keys.
        """
        # Extract attributes and relationships
        attributes = resource.get('attributes', {})
        relationships = resource.get('relationships', {})

        # Extract scope data from relationships
        scope_data = {}
        scope_rel = relationships.get('scope', {})
        if scope_rel and isinstance(scope_rel, dict):
            scope_data_rel = scope_rel.get('data', {})
            if scope_data_rel and isinstance(scope_data_rel, dict):
                scope_data = scope_data_rel.get('attributes', {})

        # Build the flattened record
        flattened = {
            # Top-level fields
            "program_id": scope_data.get("program_id"),
            "name": attributes.get("name"),
            "platform": Platform.BUGCROWD.value,
            "status": ProgramStatus[attributes.get("status", "unknown").upper()].value,
            "url": attributes.get("url"),
            # Reward
            "reward": {
                "has_bounty": attributes.get("bounty", False),
                "currency": attributes.get("currency", "USD"),
                "min_reward": attributes.get("min_bounty"),
                "max_reward": attributes.get("max_bounty"),
            },
            # Scope
            "scope": {
                "program_id": scope_data.get("program_id"),
                "in_scope": scope_data.get("in_scope", []),
                "out_of_scope": scope_data.get("out_of_scope", []),
                "allowed_types": scope_data.get("allowed_types", []),
                "restrictions": scope_data.get("restrictions", []),
                "testing_limitations": scope_data.get("testing_limitations", []),
                "notes": scope_data.get("notes", ""),
                "source": scope_data.get("source", ""),
                "last_validated": scope_data.get("last_validated"),
            },
        }
        return flattened

    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        """
        Fetch public program records from Bugcrowd via HTTP (JSON:API format).

        Yields:
            PublicProgramsResponse: Each response contains a batch of records, pagination, and source metadata.

        Raises:
            TransportUnavailableError: If the transport is unavailable (e.g., network down, service unavailable).
            MalformedResponseError: If the response is malformed.
            RateLimitExceededError: If the rate limit is exceeded.
            AuthFailureError: If authentication or authorization fails.
            TransientTransportFailureError: For transient failures (e.g., timeout, connection reset).
        """
        session = requests.Session()
        # Set up headers
        headers = {
            'Accept': 'application/vnd.bugcrowd+json',
        }
        # Set up authentication header if token is provided (format: "USERNAME:TOKEN")
        if self.auth_token:
            headers['Authorization'] = f'Token {self.auth_token}'
        session.headers.update(headers)

        offset = 0
        limit = min(self.per_page, 100)  # Ensure we never exceed 100
        pages_fetched = 0

        while True:
            # Check if we've reached the max_pages limit
            if self.max_pages is not None and pages_fetched >= self.max_pages:
                break

            # Prepare request parameters (JSON:API pagination)
            params = {
                'page[limit]': limit,
                'page[offset]': offset,
            }

            # Attempt the request with retries for transient errors
            last_exception = None
            for attempt in range(self.max_retries + 1):
                # Phase 24.1 (F-5): budget BEFORE each HTTP attempt (counts retries)
                if self._request_budget is not None:
                    if not self._request_budget.record_attempt():
                        raise TransportUnavailableError("Request budget exhausted")
                try:
                    response = session.get(
                        self.base_url,
                        params=params,
                        timeout=self.timeout,
                    )
                    # If we get a successful response (status code < 500), break out of retry loop
                    if response.status_code < 500:
                        # Phase 24.1 (F-5): clear stale exception from prior
                        # failed attempts so a successful retry is not
                        # incorrectly rejected by the post-loop check
                        last_exception = None
                        break
                    # For 5xx errors, we may retry
                    last_exception = TransientTransportFailureError(
                        f"Server error: {response.status_code} {response.reason}"
                    )
                except (Timeout, ConnectionError) as e:
                    last_exception = TransientTransportFailureError(str(e))
                except RequestException as e:
                    # For other requests exceptions, treat as transport unavailable
                    last_exception = TransportUnavailableError(str(e))

                # If we've exhausted retries, break and raise the last exception
                if attempt == self.max_retries:
                    if last_exception:
                        raise last_exception
                    # Fallback (should not happen)
                    raise TransportUnavailableError("Unknown error after retries")

                # Wait before retrying (exponential backoff)
                time.sleep(2 ** attempt)

            # If we have an exception from the retry loop, raise it
            if last_exception:
                raise last_exception

            # Handle HTTP status codes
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
                # For any other non-200 status, treat as malformed response
                raise MalformedResponseError(
                    f"Unexpected status code: {response.status_code} {response.reason}"
                )

            # Parse JSON response
            try:
                data = response.json()
            except ValueError as e:
                raise MalformedResponseError(f"Invalid JSON response: {e}")

            # Validate JSON:API response structure
            if not isinstance(data, dict):
                raise MalformedResponseError("Response is not a JSON object")
            if 'data' not in data or not isinstance(data['data'], list):
                raise MalformedResponseError("Missing or invalid 'data' field in response")
            if 'links' not in data or not isinstance(data['links'], dict):
                raise MalformedResponseError("Missing or invalid 'links' field in response")

            # Build PaginationMetadata from JSON:API response
            # Note: JSON:API does not provide total records or total pages, so we set them to None.
            # We can determine if there is a next page by the presence of 'links.next'.
            # We cannot determine has_prev from the response alone, but we know we are on the first page if offset == 0.
            page_number = (offset // limit) + 1  # Page number starting at 1
            has_next = bool(data['links'].get('next'))
            has_prev = offset > 0  # We have a previous page if offset is not 0

            pagination = PaginationMetadata(
                page=page_number,
                per_page=limit,
                total_pages=None,  # Unknown
                total_records=None,  # Unknown
                has_next=has_next,
                has_prev=has_prev,
            )

            # Build SourceMetadata
            source = SourceMetadata(
                source="Bugcrowd",
                fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                request_id=response.headers.get('X-Request-ID'),
            )

            # Flatten the JSON:API resources into the expected format
            flattened_records = [
                self._flatten_program_resource(resource)
                for resource in data['data']
            ]

            # Yield the response for this page
            yield PublicProgramsResponse(
                records=flattened_records,
                pagination=pagination,
                source=source,
            )

            pages_fetched += 1

            # If there is no next link, break
            if not has_next:
                break

            # Otherwise, update offset for the next page
            offset += limit