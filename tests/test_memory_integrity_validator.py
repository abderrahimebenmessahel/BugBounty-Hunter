#!/usr/bin/env python3
"""
Memory Integrity Validator Tests - 16 Tests

Tests the mechanical memory integrity validator for the three canonical memory files.
"""

import json
import tempfile
from pathlib import Path
import sys

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from tools.memory_integrity_validator import MemoryIntegrityValidator


class TestMemoryIntegrityValidator:
    """Test suite for MemoryIntegrityValidator."""
    
    def setup_method(self):
        """Create a temporary project structure for testing."""
        self.temp_dir = Path(tempfile.mkdtemp())
        self.memory_files = {
            "PROJECT_MEMORY.md": self.temp_dir / "PROJECT_MEMORY.md",
            "PROJECT_ARCHITECTURE.md": self.temp_dir / "PROJECT_ARCHITECTURE.md",
            "PROJECT_RUNTIME_PATHS.md": self.temp_dir / "PROJECT_RUNTIME_PATHS.md",
        }
        self.data_dir = self.temp_dir / "data"
        self.data_dir.mkdir()
        
        # Write valid baseline content
        self._write_valid_baseline()
        
    def teardown_method(self):
        """Clean up temp directory."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def _write_valid_baseline(self):
        """Write valid baseline content to all three files."""
        # Common header
        header = """**Version**: V6.5 Phase 15E Complete
**Last Updated**: 2026-09-01

## CURRENT VERIFIED STATE (2026-09-01)

| Component | Status | Evidence Class | Notes |
|-----------|--------|----------------|-------|
| Test | VERIFIED | A | Test |
"""
        
        # PROJECT_MEMORY.md
        self.memory_files["PROJECT_MEMORY.md"].write_text(header + """
## 1. Test Section

Content here.

## 60. Previous Section

**STATUS: SUPERSEDED** — Superseded by Section 61.

## 61. Current Section

Content here.

## 62. Phase 15C.8.4: First Controlled HackerOne Live Validation — COMPLETE — **CLAIMED — NOT INDEPENDENTLY VERIFIED**

**STATUS: CLAIMED — NOT INDEPENDENTLY VERIFIED** — This is an unverified claim.
""", encoding="utf-8")
        
        # PROJECT_ARCHITECTURE.md
        self.memory_files["PROJECT_ARCHITECTURE.md"].write_text(header + """
## 1. Test Section

Content here.

## 43.7. Previous Subsection

**STATUS: SUPERSEDED** — Superseded by Section 43.

## 43. Current Section

Content here.
""", encoding="utf-8")
        
        # PROJECT_RUNTIME_PATHS.md
        self.memory_files["PROJECT_RUNTIME_PATHS.md"].write_text(header + """
## 1. Test Section

Content here.

## 20.8. Current Section

Content here.

## 21. Phase 15C.8.3: Final Human-Gated Live Preflight — COMPLETE — **SUPERSEDED BY SECTION 20.8**

**STATUS: SUPERSEDED** — Superseded by Section 20.8.
""", encoding="utf-8")
    
    def _create_validator(self):
        """Create a validator instance with our temp directory."""
        return MemoryIntegrityValidator(self.temp_dir)
    
    # =========================================================================
    # Section Numbering Tests (4 tests)
    # =========================================================================
    
    def test_no_duplicate_section_numbers(self):
        """Test that duplicate section numbers are detected as ERROR."""
        validator = self._create_validator()
        # Add a duplicate section
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n## 1. Duplicate Section\n\nDuplicate content.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail with duplicate section"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "DUPLICATE_SECTION" for i in errors), "Should have DUPLICATE_SECTION error"
    
    def test_sequential_section_ordering_warning(self):
        """Test that out-of-order sections generate WARNING."""
        validator = self._create_validator()
        # Add a section with lower number after higher
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n## 50. Higher Section\n\nContent.\n\n## 30. Lower Section\n\nContent.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        warnings = [i for i in validator.issues if i.severity == "WARNING"]
        assert any(i.rule == "SECTION_ORDER" for i in warnings), "Should have SECTION_ORDER warning"
    
    def test_valid_sequential_ordering_passes(self):
        """Test that properly ordered sections pass."""
        validator = self._create_validator()
        # Already in order from baseline
        result = validator.validate_all()
        assert result is True, "Should pass with valid ordering"
    
    def test_subsection_numbering(self):
        """Test that subsection numbering (e.g., 1.1, 1.2) works."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n## 2. Parent Section\n\nContent.\n\n### 2.1. Subsection\n\nContent.\n\n### 2.2. Another Subsection\n\nContent.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is True, "Should pass with valid subsection ordering"
    
    # =========================================================================
    # Header Consistency Tests (3 tests)
    # =========================================================================
    
    def test_header_date_format_valid(self):
        """Test that valid date format passes."""
        validator = self._create_validator()
        result = validator.validate_all()
        assert result is True, "Should pass with valid date format"
    
    def test_header_date_invalid_format_error(self):
        """Test that invalid date format is detected as ERROR."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        # Replace only the header date with invalid format (matches pattern but invalid date)
        content = content.replace("**Last Updated**: 2026-09-01", "**Last Updated**: 2026-13-01")  # Invalid month
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail with invalid date format"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "INVALID_DATE_FORMAT" for i in errors), "Should have INVALID_DATE_FORMAT error"
    
    def test_cross_file_header_date_consistency(self):
        """Test that header dates match across all three files."""
        validator = self._create_validator()
        # Change date in one file's header only
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content = content.replace("**Last Updated**: 2026-09-01", "**Last Updated**: 2026-08-15")
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail with date mismatch"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "CROSS_FILE_DATE_MISMATCH" for i in errors), "Should have CROSS_FILE_DATE_MISMATCH error"
    
    # =========================================================================
    # Superseded Markers Tests (3 tests)
    # =========================================================================
    
    def test_section_60_superseded_marker_required(self):
        """Test that Section 60 without SUPERSEDED marker is ERROR."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        # Remove ALL SUPERSEDED markers from Section 60
        content = content.replace("**STATUS: SUPERSEDED**", "Status removed")
        content = content.replace("**SUPERSEDED BY SECTION 61**", "")
        content = content.replace("Superseded by Section 61.", "replacement record")
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without SUPERSEDED marker"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "MISSING_SUPERSEDED" for i in errors), "Should have MISSING_SUPERSEDED error"
    
    def test_section_43_7_superseded_marker_required(self):
        """Test that Section 43.7 without SUPERSEDED marker is ERROR."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_ARCHITECTURE.md"].read_text()
        content = content.replace("**STATUS: SUPERSEDED**", "Status removed")
        content = content.replace("**SUPERSEDED BY SECTION 43**", "")
        content = content.replace("Superseded by Section 43.", "replacement record")
        self.memory_files["PROJECT_ARCHITECTURE.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without SUPERSEDED marker"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "MISSING_SUPERSEDED" for i in errors), "Should have MISSING_SUPERSEDED error"
    
    def test_section_21_superseded_marker_required(self):
        """Test that Section 21 without SUPERSEDED marker is ERROR."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_RUNTIME_PATHS.md"].read_text()
        content = content.replace("**STATUS: SUPERSEDED**", "Status removed")
        content = content.replace("**SUPERSEDED BY SECTION 20.8**", "")
        content = content.replace("Superseded by Section 20.8.", "replacement record")
        self.memory_files["PROJECT_RUNTIME_PATHS.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without SUPERSEDED marker"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "MISSING_SUPERSEDED" for i in errors), "Should have MISSING_SUPERSEDED error"
    
    # =========================================================================
    # Live Validation Claims Tests (3 tests)
    # =========================================================================
    
    def test_phase_15c84_claim_without_disclaimer_error(self):
        """Test that Phase 15C.8.4 claim without disclaimer is ERROR."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        # Remove ALL disclaimers
        content = content.replace("NOT INDEPENDENTLY VERIFIED", "VERIFIED")
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without disclaimer"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "UNVERIFIED_CLAIM" for i in errors), "Should have UNVERIFIED_CLAIM error"
    
    def test_phase_15c84_claim_with_disclaimer_passes(self):
        """Test that Phase 15C.8.4 claim with disclaimer passes."""
        validator = self._create_validator()
        # Baseline already has disclaimer
        result = validator.validate_all()
        assert result is True, "Should pass with disclaimer"
    
    def test_live_validation_claim_variations_detected(self):
        """Test that various phrasings of the claim are detected."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n## 63. Phase 15C.8.4: First Controlled HackerOne Live Validation COMPLETE\n\nContent.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without disclaimer"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "UNVERIFIED_CLAIM" for i in errors), "Should detect variation"
    
    # =========================================================================
    # Cross-Reference Tests (3 tests)
    # =========================================================================
    
    def test_reference_to_superseded_section_warning(self):
        """Test that reference to superseded section without note is WARNING."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\nSee Section 60 for details.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        warnings = [i for i in validator.issues if i.severity == "WARNING"]
        assert any(i.rule == "SUPERSEDED_REFERENCE" for i in warnings), "Should have SUPERSEDED_REFERENCE warning"
    
    def test_reference_with_superseded_note_passes(self):
        """Test that reference with superseded note passes."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\nSee Section 60 (SUPERSEDED BY Section 61) for details.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is True, "Should pass with superseded note"
    
    def test_multiple_superseded_references(self):
        """Test that multiple superseded references are all caught."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\nSee Section 60 and Section 43.7 for details.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        warnings = [i for i in validator.issues if i.severity == "WARNING"]
        superseded_refs = [i for i in warnings if i.rule == "SUPERSEDED_REFERENCE"]
        assert len(superseded_refs) >= 2, "Should catch both references"
    
    # =========================================================================
    # Cross-File Consistency Tests (2 tests)
    # =========================================================================
    
    def test_current_verified_state_required_in_all_files(self):
        """Test that CURRENT VERIFIED STATE section is required in all files."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content = content.replace("## CURRENT VERIFIED STATE (2026-09-01)", "## VERIFIED STATE")
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)
        
        result = validator.validate_all()
        assert result is False, "Should fail without CURRENT VERIFIED STATE"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "MISSING_CURRENT_STATE" for i in errors), "Should have MISSING_CURRENT_STATE error"
    
    def test_all_three_files_exist(self):
        """Test that missing file is detected as ERROR."""
        # Remove one file
        self.memory_files["PROJECT_ARCHITECTURE.md"].unlink()
        
        validator = MemoryIntegrityValidator(self.temp_dir)
        result = validator.validate_all()
        assert result is False, "Should fail with missing file"
        errors = [i for i in validator.issues if i.severity == "ERROR"]
        assert any(i.rule == "FILE_EXISTS" for i in errors), "Should have FILE_EXISTS error"

    # =========================================================================
    # Current-state marker tests (3 tests)
    # =========================================================================

    def test_multiple_current_phase_declarations_are_errors(self):
        """A file must have at most one canonical Current Phase declaration."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n**Current Phase**: Phase 59A\n**Current Phase**: Phase 19.4\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)

        result = validator.validate_all()
        assert result is False
        assert any(i.rule == "MULTIPLE_CURRENT_PHASE" for i in validator.issues)

    def test_single_current_phase_declaration_passes(self):
        """One canonical Current Phase declaration is valid."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n**Current Phase**: Phase 59A\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)

        assert validator.validate_all() is True

    def test_platform_specific_problem_solved_requires_review_marker(self):
        """Historical platform-only language cannot look like current truth."""
        validator = self._create_validator()
        content = self.memory_files["PROJECT_MEMORY.md"].read_text()
        content += "\n**Problem Solved**: Research via ExamplePlatform only.\n"
        self.memory_files["PROJECT_MEMORY.md"].write_text(content)

        result = validator.validate_all()
        assert result is False
        assert any(i.rule == "UNREVIEWED_PROBLEM_SOLVED" for i in validator.issues)
    
    # =========================================================================
    # Precondition Check Tests (1 test)
    # =========================================================================
    
    def test_precondition_check_blocks_on_claimed_entries(self):
        """Test that precondition check blocks on CLAIMED ledger entries."""
        validator = self._create_validator()
        
        # Create ledger with CLAIMED entry
        ledger = {
            "schema_version": "1.0",
            "entries": [
                {
                    "event_id": "evt-test",
                    "status": "CLAIMED — NOT INDEPENDENTLY VERIFIED",
                    "type": "TEST"
                }
            ]
        }
        ledger_path = self.data_dir / "live_event_ledger.json"
        ledger_path.write_text(json.dumps(ledger))
        
        can_proceed, message = validator.check_precondition_for_report("test-report")
        assert can_proceed is False, "Should not proceed with CLAIMED entries"
        assert "CLAIMED" in message, "Message should mention CLAIMED"
    
    def test_precondition_check_passes_with_valid_ledger(self):
        """Test that precondition check passes with verified ledger."""
        validator = self._create_validator()
        
        # Create ledger with only VERIFIED entries
        ledger = {
            "schema_version": "1.0",
            "entries": [
                {
                    "event_id": "evt-test",
                    "status": "COMPLETED",
                    "type": "TEST",
                    "independent_verification": "YES"
                }
            ]
        }
        ledger_path = self.data_dir / "live_event_ledger.json"
        ledger_path.write_text(json.dumps(ledger))
        
        can_proceed, message = validator.check_precondition_for_report("test-report")
        assert can_proceed is True, "Should proceed with verified entries"
        assert "passed" in message.lower(), "Message should indicate success"


def run_tests():
    """Run all tests and report results."""
    test_instance = TestMemoryIntegrityValidator()
    test_methods = [m for m in dir(test_instance) if m.startswith("test_")]
    
    passed = 0
    failed = 0
    
    for method_name in test_methods:
        test_instance.setup_method()
        try:
            method = getattr(test_instance, method_name)
            method()
            print(f"✅ {method_name}")
            passed += 1
        except Exception as e:
            print(f"❌ {method_name}: {e}")
            failed += 1
        finally:
            test_instance.teardown_method()
    
    print(f"\n{'='*60}")
    print(f"Results: {passed} passed, {failed} failed")
    print(f"{'='*60}")
    
    return failed == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
