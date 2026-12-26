from __future__ import annotations

from typing import Iterator, Dict, Any, List, Union, Optional
from .source import ProgramSource

# We'll accept either Program objects or dicts; if dicts, we use them directly.
# If Program objects, we convert to dict.
from models.program import Program
from tests.mock_data import make_program, make_minimal_program


class LocalMockProgramSource(ProgramSource):
    """Deterministic mock program source for testing.

    Yields a fixed set of synthetic program data dictionaries.
    """

    def __init__(self, programs: Optional[List[Union[Dict[str, Any], Program]]] = None):
        """Initialize with a list of program dictionaries or Program objects.

        If programs is None, returns an empty list.
        """
        if programs is None:
            self._programs: List[Dict[str, Any]] = []
        else:
            # Convert any Program objects to dicts, keep dicts as is.
            self._programs: List[Dict[str, Any]] = []
            for p in programs:
                if isinstance(p, Program):
                    self._programs.append(p.to_dict())
                elif isinstance(p, dict):
                    self._programs.append(p)
                else:
                    raise TypeError("Programs must be dict or Program instances")

    def fetch_programs(self) -> Iterator[Dict[str, Any]]:
        """Yield each program dictionary in deterministic order."""
        for prog in self._programs:
            yield prog