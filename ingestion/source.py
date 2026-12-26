from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Iterator, Dict, Any, Optional, Union

from models.program import Program
from models.scope import Scope
from scope_validator import ScopeValidator, AuthorizationResult

from .bugcrowd_public import parse_public_program_record


class NormalizationError(Exception):
    """Raised when raw program data cannot be normalized into a Program object."""
    pass


class ValidationError(Exception):
    """Raised when a Program object fails validation."""
    pass


class ProgramSource(ABC):
    """Abstract base class for external program sources."""

    @abstractmethod
    def fetch_programs(self) -> Iterator[Dict[str, Any]]:
        """Yield raw program data dictionaries.

        Each dictionary should contain the fields necessary to construct a Program
        object via Program.from_dict.

        Returns:
            An iterator over raw program data.
        """
        pass


@dataclass
class ProgramNormalizer:
    """Normalizes raw program data into Program objects."""

    def normalize(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Convert raw program data into a Program object.

        Args:
            raw: Dictionary containing program data.

        Returns:
            A dictionary representing the normalized program.

        Raises:
            NormalizationError: If the data cannot be normalized.
        """
        try:
            # Make a copy to avoid modifying the original
            raw = dict(raw)
            # If the raw data has an 'id' field but no 'program_id', use 'id' for 'program_id' and remove the 'id' field
            if "id" in raw and "program_id" not in raw:
                raw["program_id"] = raw.pop("id")
            # Combine description into notes
            if "description" in raw and isinstance(raw["description"], str):
                desc = raw["description"]
                if "notes" in raw and isinstance(raw["notes"], str):
                    raw["notes"] = (raw["notes"] + " " + desc).strip()
                else:
                    raw["notes"] = desc
                # Remove description field
                del raw["description"]
            # Handle safe_harbor
            if "safe_harbor" in raw and isinstance(raw["safe_harbor"], bool) and raw["safe_harbor"]:
                if "notes" in raw and isinstance(raw["notes"], str):
                    raw["notes"] = (raw["notes"] + " Safe harbor: true").strip()
                else:
                    raw["notes"] = "Safe harbor: true"
                # Remove safe_harbor field
                del raw["safe_harbor"]
            # Remove fields not in Program model: created_at, updated_at
            raw.pop("created_at", None)
            raw.pop("updated_at", None)
            # Ensure scope program_id matches top-level program_id (fail-closed)
            if "scope" in raw and isinstance(raw["scope"], dict) and raw.get("program_id") is not None:
                raw["scope"]["program_id"] = raw["program_id"]
            # Remove any other fields not expected by Program model
            expected_fields = {
                "program_id", "name", "platform", "status", "reward", "url",
                "last_reviewed", "notes", "scope", "restrictions"
            }
            keys_to_remove = [k for k in raw.keys() if k not in expected_fields]
            for k in keys_to_remove:
                del raw[k]
            program = Program.from_dict(raw)
            return program.to_dict()
        except (TypeError, ValueError) as e:
            raise NormalizationError(f"Failed to normalize program data: {e}") from e


@dataclass
class ProgramValidator:
    """Validates Program objects for internal consistency and scope correctness."""

    scope_validator: Optional[ScopeValidator] = field(default_factory=ScopeValidator)

    def validate(self, program: Union[Program, Dict[str, Any]]) -> Dict[str, Any]:
        """Validate a Program object or dictionary.

        Args:
            program: The Program to validate, or a dictionary that can be converted to a Program.

        Returns:
            A dictionary representing the validated program.

        Raises:
            ValidationError: If the program fails validation.
        """
        if isinstance(program, dict):
            # Make a copy to avoid modifying the original
            program = dict(program)
            # If the raw data has an 'id' field but no 'program_id', use 'id' for 'program_id' and remove the 'id' field
            if "id" in program and "program_id" not in program:
                program["program_id"] = program.pop("id")
            # Combine description into notes
            if "description" in program and isinstance(program["description"], str):
                desc = program["description"]
                if "notes" in program and isinstance(program["notes"], str):
                    program["notes"] = (program["notes"] + " " + desc).strip()
                else:
                    program["notes"] = desc
                # Remove description field
                del program["description"]
            # Handle safe_harbor
            if "safe_harbor" in program and isinstance(program["safe_harbor"], bool) and program["safe_harbor"]:
                if "notes" in program and isinstance(program["notes"], str):
                    program["notes"] = (program["notes"] + " Safe harbor: true").strip()
                else:
                    program["notes"] = "Safe harbor: true"
                # Remove safe_harbor field
                del program["safe_harbor"]
            # Remove fields not in Program model: created_at, updated_at
            program.pop("created_at", None)
            program.pop("updated_at", None)
            # Ensure scope program_id matches top-level program_id (fail-closed)
            if "scope" in program and isinstance(program["scope"], dict) and program.get("program_id") is not None:
                program["scope"]["program_id"] = program["program_id"]
            # Remove any other fields not expected by Program model
            expected_fields = {
                "program_id", "name", "platform", "status", "reward", "url",
                "last_reviewed", "notes", "scope", "restrictions"
            }
            keys_to_remove = [k for k in program.keys() if k not in expected_fields]
            for k in keys_to_remove:
                del program[k]
            program = Program.from_dict(program)
        # Now program is a Program instance
        # Check essential fields
        if not program.program_id or not program.program_id.strip():
            raise ValidationError("program_id must be a non-empty string")
        if not program.name or not program.name.strip():
            raise ValidationError("name must be a non-empty string")

        # If a scope is present, ensure it belongs to this program
        if program.scope is not None:
            if program.scope.program_id != program.program_id:
                raise ValidationError(
                    f"Scope program_id '{program.scope.program_id}' does not match "
                    f"program program_id '{program.program_id}'"
                )
            # Optionally, we could validate the scope's assets here, but the Scope
            # model already does basic validation in __post_init__.

        # Additional validation could be added here, e.g., checking that
        # the program's restrictions are valid strings, etc.

        return program.to_dict()