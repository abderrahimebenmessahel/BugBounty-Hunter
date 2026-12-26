from __future__ import annotations

from typing import Iterator, Dict, Any, Optional
from .source import ProgramSource


class BugcrowdProgramSource(ProgramSource):
    """
    Adapter for fetching Bugcrowd programs.

    This adapter implements the ProgramSource contract but leaves the actual
    network transport unimplemented. It is intended to be extended with a
    real HTTP client when network access is authorized.

    Configuration:
        api_token (str): Bugcrowd API token for authentication.
        per_page (int): Number of programs to fetch per page (default: 100).
        max_pages (Optional[int]): Maximum number of pages to fetch (None for all).
    """

    def __init__(
        self,
        api_token: str,
        per_page: int = 100,
        max_pages: Optional[int] = None,
    ) -> None:
        """Validate configuration and store settings.

        Args:
            api_token: Bugcrowd API token (required).
            per_page: Number of programs per API page (1-100).
            max_pages: Maximum number of pages to fetch (None for no limit).

        Raises:
            ValueError: If api_token is empty or per_page is out of range.
        """
        if not api_token or not isinstance(api_token, str):
            raise ValueError("api_token must be a non-empty string")
        if not isinstance(per_page, int) or per_page < 1 or per_page > 100:
            raise ValueError("per_page must be an integer between 1 and 100")
        if max_pages is not None and (not isinstance(max_pages, int) or max_pages < 1):
            raise ValueError("max_pages must be a positive integer or None")

        self.api_token = api_token
        self.per_page = per_page
        self.max_pages = max_pages

    def fetch_programs(self) -> Iterator[Dict[str, Any]]:
        """Fetch programs from Bugcrowd.

        This method is intentionally unimplemented to prevent accidental
        network requests. Subclasses or future implementations should
        override this method with actual HTTP calls to the Bugcrowd API.

        Raises:
            NotImplementedError: Always raised to indicate missing transport.
        """
        raise NotImplementedError(
            "BugcrowdProgramSource.fetch_programs is not implemented. "
            "Implement network transport in a subclass or future version."
        )