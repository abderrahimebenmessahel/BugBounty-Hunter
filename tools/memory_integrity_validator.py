#!/usr/bin/env python3
"""
Mechanical Memory Integrity Validator for BugBounty-Hunter

Validates the three canonical memory files for:
1. Section numbering integrity (no duplicates, sequential)
2. Header consistency (Last Updated dates)
3. Superseded section markers
4. Live validation claims properly marked
5. Cross-file reference consistency

Run: python tools/memory_integrity_validator.py
"""

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Dict, Tuple, Optional, Set, Callable
from collections import Counter


@dataclass
class ValidationIssue:
    severity: str  # "ERROR", "WARNING", "INFO"
    file: str
    line: int
    message: str
    rule: str


class MemoryIntegrityValidator:
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.memory_files = {
            "PROJECT_MEMORY.md": project_root / "PROJECT_MEMORY.md",
            "PROJECT_ARCHITECTURE.md": project_root / "PROJECT_ARCHITECTURE.md",
            "PROJECT_RUNTIME_PATHS.md": project_root / "PROJECT_RUNTIME_PATHS.md",
        }
        self.issues: List[ValidationIssue] = []
        self.section_maps: Dict[str, List[Tuple[int, str, int]]] = {}  # file -> [(line_num, section_num, level)]

    def validate_all(self) -> bool:
        """Run all validation checks. Returns True if no ERROR issues."""
        self.issues = []
        
        for name, path in self.memory_files.items():
            if not path.exists():
                self.issues.append(ValidationIssue("ERROR", name, 0, f"File not found: {path}", "FILE_EXISTS"))
                continue
            
            content = path.read_text(encoding="utf-8")
            lines = content.splitlines()
            
            # Run all checks for this file
            self._check_section_numbering(name, lines)
            self._check_header_consistency(name, lines)
            self._check_current_phase_markers(name, lines)
            self._check_problem_solved_markers(name, lines)
            self._check_superseded_markers(name, lines)
            self._check_live_validation_claims(name, lines)
            self._check_cross_references(name, lines)
        
        # Cross-file checks
        self._check_cross_file_consistency()
        
        return self._report_results()

    def _check_section_numbering(self, filename: str, lines: List[str]):
        """Check for duplicate section numbers and sequential ordering."""
        section_pattern = re.compile(r'^(##+\s+)(\d+(?:\.\d+)*)\.\s+(.+)$')
        sections = []
        
        for i, line in enumerate(lines):
            match = section_pattern.match(line)
            if match:
                level = len(match.group(1))  # ## = 2, ### = 3
                section_num = match.group(2)
                title = match.group(3).strip()
                sections.append((i + 1, section_num, level, title))
        
        # Check for duplicates
        section_nums = [s[1] for s in sections]
        duplicates = [num for num, count in Counter(section_nums).items() if count > 1]
        
        for dup in duplicates:
            for line_num, sec_num, level, title in sections:
                if sec_num == dup:
                    self.issues.append(ValidationIssue(
                        "ERROR", filename, line_num,
                        f"Duplicate section number: {sec_num} - '{title}'",
                        "DUPLICATE_SECTION"
                    ))
        
        # Check ordering only among peers.  Markdown heading depth alone is
        # not sufficient: a `## 43.7` subsection may intentionally precede
        # the next top-level `## 43` record in historical memory.  Comparing
        # it with whole-number sections produces a false warning.
        for component_count in sorted({len(s[1].split('.')) for s in sections}):
            level_sections = [
                s for s in sections if len(s[1].split('.')) == component_count]
            if len(level_sections) < 2:
                continue
            
            # Parse section numbers for ordering check
            def parse_sec(sec: str) -> Tuple[int, ...]:
                return tuple(int(x) for x in sec.split('.'))
            
            prev = None
            for line_num, sec_num, _, title in level_sections:
                current = parse_sec(sec_num)
                if prev is not None:
                    # Check if sequential (allow gaps but not backwards)
                    if current <= prev:
                        self.issues.append(ValidationIssue(
                            "WARNING", filename, line_num,
                            f"Section {sec_num} '{title}' not greater than previous {'.'.join(map(str, prev))}",
                            "SECTION_ORDER"
                        ))
                prev = current
        
        self.section_maps[filename] = [(s[0], s[1], s[2]) for s in sections]

    def _check_header_consistency(self, filename: str, lines: List[str]):
        """Check Last Updated headers are consistent and current."""
        # Pattern handles markdown bold (**Last Updated**:) and plain text
        header_pattern = re.compile(r'(?:\*\*)?(?:Last Updated|Last updated|last updated)(?:\*\*)?[:*]\s*(\d{4}-\d{2}-\d{2})', re.IGNORECASE)
        dates_found = []
        
        for i, line in enumerate(lines[:30]):  # Check first 30 lines for header
            match = header_pattern.search(line)
            if match:
                dates_found.append((i + 1, match.group(1)))
        
        if len(dates_found) > 1:
            # Multiple dates in header - check they match
            unique_dates = set(d[1] for d in dates_found)
            if len(unique_dates) > 1:
                for line_num, date in dates_found:
                    self.issues.append(ValidationIssue(
                        "ERROR", filename, line_num,
                        f"Inconsistent Last Updated dates in header: {date} (others: {unique_dates - {date}})",
                        "HEADER_DATE_INCONSISTENT"
                    ))
        
        # Check if date is reasonable (not in the future, not too old)
        for line_num, date_str in dates_found:
            try:
                from datetime import datetime
                date = datetime.strptime(date_str, "%Y-%m-%d")
                now = datetime.now()
                if date > now:
                    self.issues.append(ValidationIssue(
                        "WARNING", filename, line_num,
                        f"Last Updated date is in the future: {date_str}",
                        "FUTURE_DATE"
                    ))
                elif (now - date).days > 90:
                    self.issues.append(ValidationIssue(
                        "INFO", filename, line_num,
                        f"Last Updated date is >90 days old: {date_str}",
                        "STALE_DATE"
                    ))
            except ValueError:
                self.issues.append(ValidationIssue(
                    "ERROR", filename, line_num,
                    f"Invalid date format in header: {date_str}",
                    "INVALID_DATE_FORMAT"
                ))

    def _check_current_phase_markers(self, filename: str, lines: List[str]):
        """Allow one canonical ``Current Phase:`` declaration per file."""
        pattern = re.compile(r'^\s*(?:\*\*)?Current Phase(?:\*\*)?\s*:', re.IGNORECASE)
        matches = [(index + 1, line) for index, line in enumerate(lines) if pattern.search(line)]

        if len(matches) > 1:
            for line_num, _ in matches:
                self.issues.append(ValidationIssue(
                    "ERROR", filename, line_num,
                    "More than one canonical 'Current Phase' declaration; retain one and label older snapshots HISTORICAL or SUPERSEDED",
                    "MULTIPLE_CURRENT_PHASE",
                ))

    def _check_problem_solved_markers(self, filename: str, lines: List[str]):
        """Require review status for platform-specific Problem Solved statements."""
        problem_pattern = re.compile(r'\bProblem Solved\b.*\bvia\b', re.IGNORECASE)
        reviewed_pattern = re.compile(r'\b(?:HISTORICAL|CURRENT-REVIEWED)\b', re.IGNORECASE)

        for index, line in enumerate(lines):
            if problem_pattern.search(line) and not reviewed_pattern.search(line):
                self.issues.append(ValidationIssue(
                    "ERROR", filename, index + 1,
                    "Platform-specific 'Problem Solved ... via ...' statement must be marked HISTORICAL or CURRENT-REVIEWED",
                    "UNREVIEWED_PROBLEM_SOLVED",
                ))

    def _check_superseded_markers(self, filename: str, lines: List[str]):
        """Check that superseded sections are properly marked."""
        # Look for sections that should be superseded
        superseded_patterns = [
            (r"## 60\.", "PROJECT_MEMORY.md", "Section 60 should be marked SUPERSEDED BY Section 61"),
            (r"## 43\.7", "PROJECT_ARCHITECTURE.md", "Section 43.7 should be marked SUPERSEDED BY Section 43"),
            (r"## 21\.", "PROJECT_RUNTIME_PATHS.md", "Section 21 should be marked SUPERSEDED BY Section 20.8"),
        ]
        
        for pattern, target_file, msg in superseded_patterns:
            if filename != target_file:
                continue
            
            for i, line in enumerate(lines):
                if re.match(pattern, line.strip()):
                    # Check if next few lines contain SUPERSEDED marker
                    context = "\n".join(lines[i:i+10])
                    if "SUPERSEDED" not in context.upper():
                        self.issues.append(ValidationIssue(
                            "ERROR", filename, i + 1,
                            f"{msg} - missing SUPERSEDED marker",
                            "MISSING_SUPERSEDED"
                        ))
                    break

    def _check_live_validation_claims(self, filename: str, lines: List[str]):
        """Check that Phase 15C.8.4 live validation claims are marked as unverified."""
        content = "\n".join(lines)
        
        # Check for Phase 15C.8.4 claims
        if "Phase 15C.8.4" in content or "15C.8.4" in content:
            # Look for the claim without the disclaimer
            claim_patterns = [
                r"Phase 15C\.8\.4.*COMPLETE",
                r"15C\.8\.4.*First Controlled HackerOne Live Validation",
                r"First Controlled HackerOne Live Validation.*COMPLETE",
            ]
            
            for pattern in claim_patterns:
                matches = list(re.finditer(pattern, content, re.IGNORECASE))
                for match in matches:
                    # Get line number
                    line_num = content[:match.start()].count('\n') + 1
                    # Check if the specific claim has a disclaimer AFTER it (not before)
                    # Look in a window after the match (500 chars)
                    context_after = content[match.end():match.end() + 500]
                    
                    # "CLAIMED" alone is not a sufficient disclaimer.  The
                    # non-verification qualifier must remain adjacent to the
                    # claim so it cannot be silently upgraded to verified.
                    if "NOT INDEPENDENTLY VERIFIED" not in context_after.upper():
                        self.issues.append(ValidationIssue(
                            "ERROR", filename, line_num,
                            f"Phase 15C.8.4 live validation claim missing 'CLAIMED — NOT INDEPENDENTLY VERIFIED' disclaimer",
                            "UNVERIFIED_CLAIM"
                        ))

    def _check_cross_references(self, filename: str, lines: List[str]):
        """Check cross-references to other files/sections."""
        content = "\n".join(lines)
        
        # Check for references to superseded sections without note
        superseded_refs = [
            (r"Section 60", "Section 61"),
            (r"Section 43\.7", "Section 43"),
            (r"Section 21\b", "Section 20.8"),
        ]
        
        for old_ref, new_ref in superseded_refs:
            matches = list(re.finditer(old_ref, content))
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                # Check if nearby mentions the supersession
                context_start = max(0, match.start() - 100)
                context_end = min(len(content), match.end() + 100)
                context = content[context_start:context_end]
                
                if "SUPERSEDED" not in context.upper() and "superseded" not in context.lower():
                    self.issues.append(ValidationIssue(
                        "WARNING", filename, line_num,
                        f"Reference to {old_ref} without noting it's superseded by {new_ref}",
                        "SUPERSEDED_REFERENCE"
                    ))

    def _check_cross_file_consistency(self):
        """Check consistency across the three memory files."""
        # Check that all three have CURRENT VERIFIED STATE section
        for name, path in self.memory_files.items():
            if not path.exists():
                continue
            content = path.read_text(encoding="utf-8")
            if "CURRENT VERIFIED STATE" not in content:
                self.issues.append(ValidationIssue(
                    "ERROR", name, 0,
                    "Missing CURRENT VERIFIED STATE section",
                    "MISSING_CURRENT_STATE"
                ))
        
        # Check header dates match across files
        header_dates = {}
        date_pattern = re.compile(r'(?:\*\*)?(?:Last Updated|Last updated|last updated)(?:\*\*)?[:*]\s*(\d{4}-\d{2}-\d{2})', re.IGNORECASE)
        
        for name, path in self.memory_files.items():
            if not path.exists():
                continue
            content = path.read_text(encoding="utf-8")
            match = date_pattern.search(content[:500])  # First 500 chars
            if match:
                header_dates[name] = match.group(1)
        
        if len(set(header_dates.values())) > 1:
            for name, date in header_dates.items():
                self.issues.append(ValidationIssue(
                    "ERROR", name, 0,
                    f"Header date mismatch: {date} (other files: {set(header_dates.values()) - {date}})",
                    "CROSS_FILE_DATE_MISMATCH"
                ))

    def _report_results(self) -> bool:
        """Print validation results and return True if no ERROR issues."""
        errors = [i for i in self.issues if i.severity == "ERROR"]
        warnings = [i for i in self.issues if i.severity == "WARNING"]
        infos = [i for i in self.issues if i.severity == "INFO"]
        
        print("=" * 80)
        print("MEMORY INTEGRITY VALIDATION REPORT")
        print("=" * 80)
        print(f"Files checked: {len(self.memory_files)}")
        print(f"Total issues: {len(self.issues)} (Errors: {len(errors)}, Warnings: {len(warnings)}, Info: {len(infos)})")
        print()
        
        if errors:
            print("ERRORS (must fix):")
            print("-" * 80)
            for issue in errors:
                print(f"  {issue.file}:{issue.line} [{issue.rule}] {issue.message}")
            print()
        
        if warnings:
            print("WARNINGS (should fix):")
            print("-" * 80)
            for issue in warnings:
                print(f"  {issue.file}:{issue.line} [{issue.rule}] {issue.message}")
            print()
        
        if infos:
            print("INFO:")
            print("-" * 80)
            for issue in infos:
                print(f"  {issue.file}:{issue.line} [{issue.rule}] {issue.message}")
            print()
        
        if not errors and not warnings:
            print("ALL CHECKS PASSED - Memory integrity validated")
        elif not errors:
            print("NO ERRORS - Only warnings remain")
        else:
            print("VALIDATION FAILED - Errors must be fixed")
        
        print("=" * 80)
        
        return len(errors) == 0

    def check_precondition_for_report(self, report_type: str) -> Tuple[bool, str]:
        """
        Precondition check before generating any report.
        Returns (can_proceed, message).
        """
        # Run validation
        self.validate_all()
        errors = [i for i in self.issues if i.severity == "ERROR"]
        
        if errors:
            return False, f"Cannot generate {report_type}: {len(errors)} validation error(s) must be fixed first. Run validator to see details."
        
        # Check for claimed-unverified live validation entries in ledger
        ledger_path = self.project_root / "data" / "live_event_ledger.json"
        if ledger_path.exists():
            import json
            try:
                with open(ledger_path, "r") as f:
                    ledger = json.load(f)
                claimed_entries = [e for e in ledger.get("entries", []) if "CLAIMED" in e.get("status", "")]
                if claimed_entries:
                    return False, f"Cannot generate {report_type}: {len(claimed_entries)} live event ledger entry(s) are CLAIMED — NOT INDEPENDENTLY VERIFIED. These must be resolved or explicitly acknowledged."
            except Exception as e:
                return False, f"Cannot generate {report_type}: Failed to read live event ledger: {e}"
        
        return True, f"Precondition check passed for {report_type}. Memory integrity validated."


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Memory Integrity Validator for BugBounty-Hunter")
    parser.add_argument("--precondition-check", metavar="REPORT_TYPE", help="Run precondition check for report generation")
    parser.add_argument("--file", metavar="FILE", help="Validate specific file only")
    args = parser.parse_args()
    
    project_root = Path(__file__).parent.parent
    validator = MemoryIntegrityValidator(project_root)
    
    if args.precondition_check:
        can_proceed, message = validator.check_precondition_for_report(args.precondition_check)
        print(message)
        sys.exit(0 if can_proceed else 1)
    elif args.file:
        success = validator.validate_all()
        # Filter issues for specific file
        validator.issues = [i for i in validator.issues if i.file == args.file]
        success = validator._report_results()
        sys.exit(0 if success else 1)
    else:
        success = validator.validate_all()
        sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
