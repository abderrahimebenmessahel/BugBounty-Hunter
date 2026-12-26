"""Tests for Program and Finding serialization/deserialization."""

from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.finding import Finding, Severity, Confidence, FindingStatus


class TestProgramSerialization:
    def test_round_trip(self):
        original = Program(
            program_id="bc-42",
            name="ACME Corp",
            platform=Platform.BUGCROWD,
            status=ProgramStatus.ACTIVE,
            reward=RewardInfo(has_bounty=True, min_reward=100.0, max_reward=5000.0),
            url="https://bugcrowd.com/acme",
        )
        json_str = original.to_json()
        restored = Program.from_json(json_str)

        assert restored.program_id == "bc-42"
        assert restored.name == "ACME Corp"
        assert restored.platform == Platform.BUGCROWD
        assert restored.status == ProgramStatus.ACTIVE
        assert restored.reward.has_bounty is True
        assert restored.reward.min_reward == 100.0
        assert restored.reward.max_reward == 5000.0

    def test_from_dict_with_string_enums(self):
        data = {
            "program_id": "x",
            "name": "Test",
            "platform": "hackerone",
            "status": "active",
            "reward": {"has_bounty": False},
        }
        prog = Program.from_dict(data)
        assert prog.platform == Platform.HACKERONE
        assert prog.status == ProgramStatus.ACTIVE


class TestFindingSerialization:
    def test_round_trip(self):
        original = Finding(
            program_id="bc-42",
            asset="api.example.com",
            vuln_category="injection",
            title="SQL Injection in /search",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            analyst_notes="Reproducible via poc.py",
        )
        json_str = original.to_json()
        restored = Finding.from_json(json_str)

        assert restored.finding_id == original.finding_id
        assert restored.program_id == "bc-42"
        assert restored.severity == Severity.HIGH
        assert restored.confidence == Confidence.HIGH
        assert restored.status == FindingStatus.DRAFT
        assert "poc.py" in restored.analyst_notes
