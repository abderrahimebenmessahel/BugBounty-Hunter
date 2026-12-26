"""File-backed repository for Program records, built on StateStore."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from models.program import Program

from .store import StateStore


class DuplicateProgramError(Exception):
    """Raised when creating a program whose program_id already exists."""


class ProgramNotFoundError(Exception):
    """Raised when updating a program that does not exist."""


class ProgramRepository:
    """Local persistence for Program records.

    Each program is stored as one JSON file under *programs_dir*, keyed by
    program_id, via the existing StateStore. ``list``/``find`` return programs
    in ascending program_id order, so results are deterministic.
    """

    def __init__(self, programs_dir: str | Path) -> None:
        self._store = StateStore(programs_dir)

    def create(self, program: Program) -> Program:
        """Store a new program. Raises DuplicateProgramError if the id exists."""
        if self._store.load(program.program_id) is not None:
            raise DuplicateProgramError(
                f"program already exists: {program.program_id}"
            )
        self._store.save(program.program_id, program.to_dict())
        return program

    def get(self, program_id: str) -> Optional[Program]:
        """Return the program with this id, or None if it does not exist."""
        data = self._store.load(program_id)
        if data is None:
            return None
        return Program.from_dict(data)

    def update(self, program: Program) -> Program:
        """Overwrite an existing program and stamp last_reviewed.

        Raises ProgramNotFoundError if the program was never created.
        """
        if self._store.load(program.program_id) is None:
            raise ProgramNotFoundError(f"program not found: {program.program_id}")
        program.touch_reviewed()
        self._store.save(program.program_id, program.to_dict())
        return program

    def list(self) -> list[Program]:
        """Return all programs in ascending program_id order."""
        return [Program.from_dict(d) for d in self._store.load_all()]

    def find(self, predicate: Callable[[Program], bool]) -> list[Program]:
        """Return programs matching *predicate*, in ascending program_id order."""
        return [p for p in self.list() if predicate(p)]
